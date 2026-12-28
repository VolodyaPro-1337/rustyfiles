//! What a Windows program file (PE: exe, dll, sys...) says about itself: headers, sections with their entropy, imports and exports.
//!
//! The file is never trusted: every offset is checked, every list has a limit, and a table that makes no sense ends that table only.
//! Nothing is loaded or run. Reads only the parts it needs, so a 1 GB installer costs its headers and a pass over its sections.

use std::io::{self, Read, Seek, SeekFrom};

const MAX_SECTIONS: usize = 96;
const MAX_DLLS: usize = 1024;
const MAX_FUNCS: usize = 16_384;
const MAX_EXPORTS: usize = 65_536;
const MAX_NAME: usize = 512;
/// How much of one section the entropy is measured on.
const ENTROPY_MAX: u64 = 32 << 20;

#[derive(Debug, Clone, PartialEq)]
pub struct Section {
    pub name: String,
    pub rva: u32,
    pub virtual_size: u32,
    pub raw_offset: u32,
    pub raw_size: u32,
    pub flags: u32,
    /// Bits per byte, 0 to 8; packed or encrypted data is above 7.2 or so.
    pub entropy: f32,
}

impl Section {
    /// "RWX", with a dash for each right the section lacks.
    pub fn rights(&self) -> String {
        [(0x4000_0000, 'R'), (0x8000_0000, 'W'), (0x2000_0000, 'X')].iter().map(|&(bit, c)| if self.flags & bit != 0 { c } else { '-' }).collect()
    }
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct Import {
    pub dll: String,
    pub delayed: bool,
    pub functions: Vec<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Export {
    pub ordinal: u32,
    pub name: String,
    pub rva: u32,
}

#[derive(Debug, Clone, Default)]
pub struct Pe {
    pub machine: u16,
    pub is_64: bool,
    pub is_dll: bool,
    pub dotnet: bool,
    /// The header's stamp. Reproducible builds put a hash here, so it is not always a date.
    pub timestamp: u32,
    pub subsystem: u16,
    pub dll_flags: u16,
    pub entry: u32,
    pub image_base: u64,
    pub image_size: u32,
    pub linker: (u8, u8),
    /// The size of the embedded signature block; 0 when there is none. Whether it is valid is not checked here.
    pub signature_size: u32,
    /// Bytes after the last section that are not the signature.
    pub overlay: u64,
    pub sections: Vec<Section>,
    pub imports: Vec<Import>,
    pub exports: Vec<Export>,
}

impl Pe {
    pub fn machine_name(&self) -> String {
        match self.machine {
            0x014c => "x86".into(),
            0x8664 => "x64".into(),
            0xAA64 => "ARM64".into(),
            0x01c4 => "ARM (Thumb-2)".into(),
            m => format!("0x{m:04X}"),
        }
    }

    pub fn subsystem_name(&self) -> String {
        match self.subsystem {
            1 => "Native".into(),
            2 => "Windows GUI".into(),
            3 => "Windows console".into(),
            9 => "Windows CE".into(),
            10..=13 => "EFI".into(),
            16 => "Boot application".into(),
            n => n.to_string(),
        }
    }

    /// The protections the file asks for, by the names they are known by, and whether each is on.
    pub fn protections(&self) -> Vec<(&'static str, bool)> {
        let on = |bit: u16| self.dll_flags & bit != 0;
        let mut out = vec![("ASLR", on(0x0040)), ("DEP", on(0x0100)), ("CFG", on(0x4000)), ("Force integrity", on(0x0080))];
        if self.is_64 {
            out.insert(1, ("High-entropy ASLR", on(0x0020)));
        }
        out
    }
}

struct Src<R> {
    r: R,
    len: u64,
}

impl<R: Read + Seek> Src<R> {
    fn bytes(&mut self, at: u64, n: usize) -> io::Result<Vec<u8>> {
        if at.checked_add(n as u64).is_none_or(|end| end > self.len) {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "outside the file"));
        }
        self.r.seek(SeekFrom::Start(at))?;
        let mut b = vec![0; n];
        self.r.read_exact(&mut b)?;
        Ok(b)
    }

    fn text(&mut self, at: u64) -> io::Result<String> {
        let n = (self.len.saturating_sub(at)).min(MAX_NAME as u64) as usize;
        let b = self.bytes(at, n)?;
        let end = b.iter().position(|&c| c == 0).unwrap_or(n);
        Ok(b[..end].iter().map(|&c| if (0x20..0x7f).contains(&c) { c as char } else { '?' }).collect())
    }

    fn entropy(&mut self, at: u64, n: u64) -> io::Result<f32> {
        let n = n.min(self.len.saturating_sub(at)).min(ENTROPY_MAX);
        self.r.seek(SeekFrom::Start(at))?;
        let mut counts = [0u64; 256];
        let mut buf = vec![0u8; 64 << 10];
        let mut left = n;
        while left > 0 {
            let want = left.min(buf.len() as u64) as usize;
            let got = self.r.read(&mut buf[..want])?;
            if got == 0 {
                break;
            }
            buf[..got].iter().for_each(|&b| counts[b as usize] += 1);
            left -= got as u64;
        }
        Ok(entropy_of(&counts))
    }
}

fn entropy_of(counts: &[u64; 256]) -> f32 {
    let total: u64 = counts.iter().sum();
    if total == 0 {
        return 0.;
    }
    let e: f64 = counts.iter().filter(|&&c| c > 0).map(|&c| c as f64 / total as f64).map(|p| -p * p.log2()).sum();
    e as f32
}

fn u16_at(b: &[u8], at: usize) -> u16 {
    b.get(at..at + 2).map_or(0, |s| u16::from_le_bytes([s[0], s[1]]))
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    b.get(at..at + 4).map_or(0, |s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from(u32_at(b, at)) | u64::from(u32_at(b, at + 4)) << 32
}

fn bad(what: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what)
}

fn offset_of(sections: &[Section], rva: u32) -> Option<u64> {
    sections.iter().find_map(|s| {
        let d = rva.checked_sub(s.rva)?;
        (d < s.raw_size).then(|| u64::from(s.raw_offset) + u64::from(d))
    })
}

pub fn parse<R: Read + Seek>(mut r: R) -> io::Result<Pe> {
    let len = r.seek(SeekFrom::End(0))?;
    let mut f = Src { r, len };
    let dos = f.bytes(0, 64)?;
    if !dos.starts_with(b"MZ") {
        return Err(bad("no MZ header"));
    }
    let at = u64::from(u32_at(&dos, 0x3c));
    let coff = f.bytes(at, 24)?;
    if !coff.starts_with(b"PE\0\0") {
        return Err(bad("no PE header"));
    }
    let n_sections = usize::from(u16_at(&coff, 6)).min(MAX_SECTIONS);
    let opt_size = usize::from(u16_at(&coff, 20));
    let opt = f.bytes(at + 24, opt_size)?;
    let is_64 = match u16_at(&opt, 0) {
        0x10b => false,
        0x20b => true,
        _ => return Err(bad("unknown optional header")),
    };
    let mut pe = Pe {
        machine: u16_at(&coff, 4),
        is_64,
        is_dll: u16_at(&coff, 22) & 0x2000 != 0,
        timestamp: u32_at(&coff, 8),
        linker: (opt.get(2).copied().unwrap_or(0), opt.get(3).copied().unwrap_or(0)),
        entry: u32_at(&opt, 16),
        image_base: if is_64 { u64_at(&opt, 24) } else { u64::from(u32_at(&opt, 28)) },
        image_size: u32_at(&opt, 56),
        subsystem: u16_at(&opt, 68),
        dll_flags: u16_at(&opt, 70),
        ..Pe::default()
    };
    let dirs_at = if is_64 { 112 } else { 96 };
    let n_dirs = u32_at(&opt, dirs_at - 4) as usize;
    let dir = |i: usize| if i < n_dirs { (u32_at(&opt, dirs_at + i * 8), u32_at(&opt, dirs_at + i * 8 + 4)) } else { (0, 0) };

    let table = f.bytes(at + 24 + opt_size as u64, n_sections * 40)?;
    for s in table.chunks_exact(40) {
        let name = s[..8].iter().take_while(|&&c| c != 0).map(|&c| if (0x20..0x7f).contains(&c) { c as char } else { '?' }).collect();
        let (raw_offset, raw_size) = (u32_at(s, 20), u32_at(s, 16));
        let entropy = f.entropy(u64::from(raw_offset), u64::from(raw_size)).unwrap_or(0.);
        pe.sections.push(Section { name, rva: u32_at(s, 12), virtual_size: u32_at(s, 8), raw_offset, raw_size, flags: u32_at(s, 36), entropy });
    }

    // (the signature's directory entry holds a file offset, not an address)
    let (sig_at, sig_size) = dir(4);
    pe.signature_size = if sig_at != 0 { sig_size } else { 0 };
    pe.dotnet = dir(14).0 != 0;
    let end = pe.sections.iter().map(|s| u64::from(s.raw_offset) + u64::from(s.raw_size)).max().unwrap_or(0);
    pe.overlay = len.saturating_sub(end).saturating_sub(u64::from(pe.signature_size));

    // a damaged table costs that table, not the rest of the card
    pe.imports = imports(&mut f, &pe, dir(1).0, false).unwrap_or_default();
    pe.imports.extend(imports(&mut f, &pe, dir(13).0, true).unwrap_or_default());
    pe.exports = exports(&mut f, &pe, dir(0)).unwrap_or_default();
    Ok(pe)
}

fn imports<R: Read + Seek>(f: &mut Src<R>, pe: &Pe, table: u32, delayed: bool) -> io::Result<Vec<Import>> {
    let mut out = Vec::new();
    let Some(mut at) = (table != 0).then(|| offset_of(&pe.sections, table)).flatten() else { return Ok(out) };
    let (row, name_field) = if delayed { (32, 4) } else { (20, 12) };
    let mut left = MAX_FUNCS;
    while out.len() < MAX_DLLS {
        let Ok(d) = f.bytes(at, row) else { break };
        at += row as u64;
        let name = u32_at(&d, name_field);
        if name == 0 {
            break;
        }
        let Some(name_at) = offset_of(&pe.sections, name) else { break };
        // the names' list; old linkers leave it empty and fill only the address list
        let names = if delayed { u32_at(&d, 16) } else if u32_at(&d, 0) != 0 { u32_at(&d, 0) } else { u32_at(&d, 16) };
        let functions = offset_of(&pe.sections, names).map(|n| thunks(f, pe, n, &mut left)).unwrap_or_default();
        out.push(Import { dll: f.text(name_at)?, delayed, functions });
    }
    Ok(out)
}

fn thunks<R: Read + Seek>(f: &mut Src<R>, pe: &Pe, mut at: u64, left: &mut usize) -> Vec<String> {
    let mut out = Vec::new();
    let size = if pe.is_64 { 8 } else { 4 };
    while *left > 0 {
        let Ok(b) = f.bytes(at, size) else { break };
        at += size as u64;
        let v = if pe.is_64 { u64_at(&b, 0) } else { u64::from(u32_at(&b, 0)) };
        if v == 0 {
            break;
        }
        *left -= 1;
        if v >> (size * 8 - 1) == 1 {
            out.push(format!("#{}", v & 0xFFFF));
            continue;
        }
        // (two bytes of hint stand before the name)
        let name = u32::try_from(v).ok().and_then(|rva| offset_of(&pe.sections, rva)).and_then(|o| f.text(o + 2).ok());
        match name {
            Some(n) => out.push(n),
            None => break,
        }
    }
    out
}

fn exports<R: Read + Seek>(f: &mut Src<R>, pe: &Pe, (table, _): (u32, u32)) -> io::Result<Vec<Export>> {
    let Some(at) = (table != 0).then(|| offset_of(&pe.sections, table)).flatten() else { return Ok(Vec::new()) };
    let d = f.bytes(at, 40)?;
    let base = u32_at(&d, 16);
    let n_funcs = (u32_at(&d, 20) as usize).min(MAX_EXPORTS);
    let n_names = (u32_at(&d, 24) as usize).min(MAX_EXPORTS);
    let at_of = |rva: u32| offset_of(&pe.sections, rva).ok_or_else(|| bad("export table outside the sections"));
    let funcs = f.bytes(at_of(u32_at(&d, 28))?, n_funcs * 4)?;
    let mut names = vec![None; n_funcs];
    if n_names > 0 {
        let name_rvas = f.bytes(at_of(u32_at(&d, 32))?, n_names * 4)?;
        let indexes = f.bytes(at_of(u32_at(&d, 36))?, n_names * 2)?;
        for i in 0..n_names {
            let Some(slot) = names.get_mut(usize::from(u16_at(&indexes, i * 2))) else { continue };
            *slot = offset_of(&pe.sections, u32_at(&name_rvas, i * 4)).and_then(|o| f.text(o).ok());
        }
    }
    Ok(names
        .into_iter()
        .enumerate()
        .map(|(i, name)| (i, name, u32_at(&funcs, i * 4)))
        .filter(|(_, _, rva)| *rva != 0)
        .map(|(i, name, rva)| Export { ordinal: base.wrapping_add(i as u32), name: name.unwrap_or_default(), rva })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    /// A 64-bit DLL of one section: imports `Foo` and ordinal 7 from A.dll, exports `Bar`.
    fn sample() -> Vec<u8> {
        let mut b = vec![0u8; 0x400];
        let put = |b: &mut Vec<u8>, at: usize, v: &[u8]| b[at..at + v.len()].copy_from_slice(v);
        let p32 = |b: &mut Vec<u8>, at: usize, v: u32| b[at..at + 4].copy_from_slice(&v.to_le_bytes());
        put(&mut b, 0, b"MZ");
        p32(&mut b, 0x3c, 0x40);
        put(&mut b, 0x40, b"PE\0\0");
        put(&mut b, 0x44, &0x8664u16.to_le_bytes());
        put(&mut b, 0x46, &1u16.to_le_bytes());
        put(&mut b, 0x54, &240u16.to_le_bytes());
        put(&mut b, 0x56, &0x2022u16.to_le_bytes());
        let opt = 0x58;
        put(&mut b, opt, &0x20bu16.to_le_bytes());
        put(&mut b, opt + 68, &3u16.to_le_bytes());
        put(&mut b, opt + 70, &0x0140u16.to_le_bytes());
        p32(&mut b, opt + 108, 16);
        p32(&mut b, opt + 112, 0x1100); // exports
        p32(&mut b, opt + 120, 0x1000); // imports
        let sec = opt + 240;
        put(&mut b, sec, b".rdata");
        p32(&mut b, sec + 8, 0x200);
        p32(&mut b, sec + 12, 0x1000);
        p32(&mut b, sec + 16, 0x200);
        p32(&mut b, sec + 20, 0x200);
        p32(&mut b, sec + 36, 0x4000_0000);
        // the import row, its names' list, the hint and name, the DLL's name
        p32(&mut b, 0x200, 0x1040);
        p32(&mut b, 0x20c, 0x1080);
        p32(&mut b, 0x240, 0x1070);
        put(&mut b, 0x248, &(1u64 << 63 | 7).to_le_bytes());
        put(&mut b, 0x272, b"Foo\0");
        put(&mut b, 0x280, b"A.dll\0");
        // the export table: base 5, one function, one name
        p32(&mut b, 0x310, 5);
        p32(&mut b, 0x314, 1);
        p32(&mut b, 0x318, 1);
        p32(&mut b, 0x31c, 0x1140);
        p32(&mut b, 0x320, 0x1144);
        p32(&mut b, 0x324, 0x1148);
        p32(&mut b, 0x340, 0x1234);
        p32(&mut b, 0x344, 0x1150);
        put(&mut b, 0x350, b"Bar\0");
        b
    }

    #[test]
    fn a_small_dll_is_read_whole() {
        let pe = parse(Cursor::new(sample())).unwrap();
        assert_eq!((pe.machine_name().as_str(), pe.is_64, pe.is_dll, pe.dotnet), ("x64", true, true, false));
        assert_eq!(pe.subsystem_name(), "Windows console");
        assert_eq!((pe.sections[0].name.as_str(), pe.sections[0].rights().as_str()), (".rdata", "R--"));
        assert_eq!(pe.imports, [Import { dll: "A.dll".into(), delayed: false, functions: vec!["Foo".into(), "#7".into()] }]);
        assert_eq!(pe.exports, [Export { ordinal: 5, name: "Bar".into(), rva: 0x1234 }]);
        assert_eq!((pe.overlay, pe.signature_size), (0, 0));
        assert!(pe.protections().contains(&("ASLR", true)) && pe.protections().contains(&("CFG", false)));
    }

    #[test]
    fn a_cut_or_spoiled_file_never_panics() {
        let whole = sample();
        for n in 0..whole.len() {
            let _ = parse(Cursor::new(&whole[..n]));
        }
        for i in 0..whole.len() {
            let mut b = whole.clone();
            b[i] = 0xFF;
            let _ = parse(Cursor::new(b));
        }
        assert!(parse(Cursor::new(b"not a program".repeat(20))).is_err());
    }

    #[test]
    fn entropy_goes_from_zero_to_eight() {
        let mut one = [0u64; 256];
        one[0] = 100;
        assert_eq!(entropy_of(&one), 0.);
        assert!((entropy_of(&[3; 256]) - 8.).abs() < 1e-4);
        assert_eq!(entropy_of(&[0; 256]), 0.);
    }
}
