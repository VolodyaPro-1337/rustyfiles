//! Programs and libraries opened up: headers and protections, sections with their entropy, imports, exports, and the first bytes.
//! Only while Settings has "Program details in DirectLook" on; otherwise they keep their info card.

use std::path::Path;
use std::sync::Arc;

use gpui::*;
use rf_core::pe::Pe;
use rf_ui::{FluentBuilder as _, h_flex, v_flex};

use crate::look::viewer::{Prepared, Probe, Viewer};
use crate::t;
use crate::theme::Palette;

/// Packed or encrypted data comes close to 8 bits a byte; compiled code stays around 6 to 6.8.
const PACKED: f32 = 7.2;
const ROW_H: f32 = 24.;

#[derive(Default)]
pub struct PeViewer {
    view: Option<Entity<PeView>>,
}

impl Viewer for PeViewer {
    fn name(&self) -> &'static str {
        "pe"
    }
    fn priority(&self) -> i32 {
        // before the hex dump and the info card, after every viewer that knows the format better
        -40
    }
    fn can_handle(&self, f: &Probe) -> bool {
        crate::settings::pe_details() && f.is_file() && f.head.starts_with(b"MZ") && super::info::is_pe_ext(&f.path)
    }
    fn prepare(&mut self, f: &Probe, cx: &mut App) -> Prepared {
        let path = f.path.clone();
        self.view = Some(cx.new(|cx| PeView::new(&path, cx)));
        Prepared::new((980.0, 680.0), super::file_name(&f.path))
    }
    fn render(&mut self, _window: &mut Window, _cx: &mut App) -> AnyElement {
        self.view.as_ref().map_or_else(|| div().into_any_element(), |v| v.clone().into_any_element())
    }
    fn cleanup(&mut self) {
        self.view = None;
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Tab {
    Overview,
    Sections,
    Imports,
    Exports,
    Hex,
}

/// One line of a page: a heading, or cells under the page's columns.
#[derive(Clone, Debug, PartialEq)]
struct Line {
    cells: Vec<String>,
    heading: bool,
    warn: bool,
}

impl Line {
    fn row(cells: impl IntoIterator<Item = String>) -> Self {
        Self { cells: cells.into_iter().collect(), heading: false, warn: false }
    }
    fn heading(text: String) -> Self {
        Self { cells: vec![text], heading: true, warn: false }
    }
}

struct Loaded {
    overview: Arc<Vec<Line>>,
    sections: Arc<Vec<Line>>,
    imports: Arc<Vec<Line>>,
    exports: Arc<Vec<Line>>,
    hex: Arc<Vec<Line>>,
    counts: [usize; 3],
}

pub struct PeView {
    tab: Tab,
    loaded: Option<Result<Loaded, String>>,
    scroll: UniformListScrollHandle,
}

/// The column widths of a page; the last cell takes what is left.
fn columns(tab: Tab) -> &'static [f32] {
    match tab {
        Tab::Overview => &[200.],
        Tab::Sections => &[110., 100., 110., 110., 70., 80.],
        Tab::Imports => &[28.],
        Tab::Exports => &[80., 110.],
        Tab::Hex => &[90., 420.],
    }
}

fn overview(pe: &Pe, info: Option<&rf_win::pe::PeInfo>) -> Vec<Line> {
    let yes_no = |b: bool| if b { t!("Evet") } else { t!("Hayır") }.to_string();
    let mut out = Vec::new();
    let mut add = |k: &str, v: String| out.push(Line::row([k.to_string(), v]));
    if let Some(i) = info {
        for (k, v) in [(t!("Açıklama"), &i.description), (t!("Şirket"), &i.company), (t!("Sürüm"), &i.version)] {
            if let Some(v) = v {
                add(k, v.clone());
            }
        }
    }
    add(t!("İşlemci"), format!("{} · {}", pe.machine_name(), if pe.is_64 { "PE32+" } else { "PE32" }));
    add(t!("Tür"), format!("{} · {}", if pe.is_dll { "DLL" } else { "EXE" }, pe.subsystem_name()));
    add(".NET", yes_no(pe.dotnet));
    // (a reproducible build's stamp is a hash: only a date that can be one is called a date)
    let stamp = i64::from(pe.timestamp);
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64);
    let date = if (631_152_000..=now).contains(&stamp) { format!(" · {}", rf_core::format::datetime(stamp * 1000)) } else { String::new() };
    add("TimeDateStamp", format!("0x{:08X}{date}", pe.timestamp));
    add("Linker", format!("{}.{}", pe.linker.0, pe.linker.1));
    add("Entry point", format!("0x{:08X}", pe.entry));
    add("Image base", format!("0x{:X}", pe.image_base));
    add("Image size", rf_core::format::size(u64::from(pe.image_size)));
    // (present, not verified: the words must not promise more)
    add(t!("Gömülü imza"), if pe.signature_size > 0 { format!("{} ({})", t!("var, doğrulanmadı"), rf_core::format::size(u64::from(pe.signature_size))) } else { t!("yok").to_string() });
    if pe.overlay > 0 {
        add("Overlay", rf_core::format::size(pe.overlay));
    }
    for (name, on) in pe.protections() {
        out.push(Line { warn: !on && matches!(name, "ASLR" | "DEP"), ..Line::row([name.to_string(), yes_no(on)]) });
    }
    out
}

fn sections(pe: &Pe) -> Vec<Line> {
    pe.sections
        .iter()
        .map(|s| {
            let rights = s.rights();
            // writable and executable at once, or packed: what a reader looks for first
            let warn = s.entropy > PACKED || (rights.contains('W') && rights.contains('X'));
            let hex = |v: u32| format!("0x{v:08X}");
            Line { warn, ..Line::row([s.name.clone(), hex(s.rva), hex(s.virtual_size), hex(s.raw_size), rights, format!("{:.2}", s.entropy), String::new()]) }
        })
        .collect()
}

fn imports(pe: &Pe) -> Vec<Line> {
    let mut out = Vec::new();
    for i in &pe.imports {
        let delayed = if i.delayed { " · delay-load" } else { "" };
        out.push(Line::heading(format!("{} ({}){delayed}", i.dll, i.functions.len())));
        out.extend(i.functions.iter().map(|f| Line::row([String::new(), f.clone()])));
    }
    out
}

fn load(path: &Path) -> Result<Loaded, String> {
    use std::io::Read as _;
    let file = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let pe = rf_core::pe::parse(std::io::BufReader::new(file)).map_err(|e| e.to_string())?;
    let mut head = Vec::new();
    std::fs::File::open(path).and_then(|f| f.take(256 << 10).read_to_end(&mut head)).map_err(|e| e.to_string())?;
    let hex = (0..head.len().div_ceil(16)).map(|r| super::hex::row_text(&head, r)).map(|(o, h, a)| Line::row([o, h, a])).collect();
    let exports = pe.exports.iter().map(|e| Line::row([e.ordinal.to_string(), format!("0x{:08X}", e.rva), e.name.clone()])).collect();
    Ok(Loaded {
        overview: Arc::new(overview(&pe, rf_win::pe::info(path).as_ref())),
        sections: Arc::new(sections(&pe)),
        imports: Arc::new(imports(&pe)),
        exports: Arc::new(exports),
        hex: Arc::new(hex),
        counts: [pe.sections.len(), pe.imports.iter().map(|i| i.functions.len()).sum(), pe.exports.len()],
    })
}

impl PeView {
    fn new(path: &Path, cx: &mut Context<Self>) -> Self {
        let path = path.to_path_buf();
        // the entropy reads every section: a big installer takes a moment
        let task = cx.background_spawn(async move { load(&path) });
        cx.spawn(async move |this, cx| {
            let loaded = task.await;
            let _ = this.update(cx, |v, cx| {
                v.loaded = Some(loaded);
                cx.notify();
            });
        })
        .detach();
        Self { tab: Tab::Overview, loaded: None, scroll: UniformListScrollHandle::new() }
    }

    fn tabs(&self, counts: [usize; 3], p: &Palette, cx: &mut Context<Self>) -> impl IntoElement {
        let items = [
            (Tab::Overview, t!("Genel bakış").to_string()),
            (Tab::Sections, format!("{} ({})", t!("Bölümler"), counts[0])),
            (Tab::Imports, format!("{} ({})", t!("İçe aktarımlar"), counts[1])),
            (Tab::Exports, format!("{} ({})", t!("Dışa aktarımlar"), counts[2])),
            (Tab::Hex, "HEX".to_string()),
        ];
        let (selection, hover, text, dim) = (p.selection, p.hover, p.text, p.text_secondary);
        h_flex().px_3().py_2().gap_1().flex_shrink_0().border_b_1().border_color(p.divider).children(items.into_iter().map(|(tab, label)| {
            let on = tab == self.tab;
            div()
                .id(("pe-tab", tab as usize))
                .role(Role::Button)
                .aria_label(SharedString::from(label.clone()))
                .px_3()
                .py_1()
                .rounded(crate::theme::RADIUS_SM)
                .text_sm()
                .text_color(if on { text } else { dim })
                .when(on, |d| d.bg(selection))
                .when(!on, |d| d.hover(move |s| s.bg(hover)))
                .child(label)
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.tab = tab;
                    this.scroll.scroll_to_item(0, ScrollStrategy::Top);
                    cx.notify();
                }))
        }))
    }
}

fn draw(line: &Line, widths: &[f32], p: &Palette) -> AnyElement {
    let row = h_flex().h(px(ROW_H)).px_4().gap_2().items_center().whitespace_nowrap().overflow_hidden();
    if line.heading {
        return row.font_weight(FontWeight::SEMIBOLD).text_color(p.text).children(line.cells.first().cloned()).into_any_element();
    }
    row.children(line.cells.iter().enumerate().map(|(i, c)| {
        let color = if line.warn { p.danger } else if i == 0 { p.text_secondary } else { p.text };
        let cell = div().overflow_hidden().text_ellipsis().text_color(color).child(c.clone());
        match widths.get(i) {
            Some(w) => cell.w(px(*w)).flex_shrink_0(),
            None => cell.flex_1().min_w_0(),
        }
    }))
    .into_any_element()
}

impl Render for PeView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let p = Palette::for_window(window);
        let page = div().size_full().bg(p.content_bg);
        let (lines, counts) = match &self.loaded {
            None => return page.p_4().text_color(p.text_secondary).child(t!("Yükleniyor…")).into_any_element(),
            Some(Err(e)) => return page.p_4().text_color(p.danger).child(e.clone()).into_any_element(),
            Some(Ok(l)) => {
                let lines = match self.tab {
                    Tab::Overview => &l.overview,
                    Tab::Sections => &l.sections,
                    Tab::Imports => &l.imports,
                    Tab::Exports => &l.exports,
                    Tab::Hex => &l.hex,
                };
                (lines.clone(), l.counts)
            }
        };
        let widths = columns(self.tab);
        let head: &[&str] = match self.tab {
            Tab::Sections => &["Name", "RVA", "Virtual size", "Raw size", "Rights", "Entropy"],
            Tab::Exports => &["Ordinal", "RVA", "Name"],
            _ => &[],
        };
        let head = (!head.is_empty()).then(|| draw(&Line { cells: head.iter().map(|s| s.to_string()).collect(), heading: false, warn: false }, widths, &p));
        let colors = p.clone();
        let n = lines.len();
        v_flex()
            .size_full()
            .bg(p.content_bg)
            .child(self.tabs(counts, &p, cx))
            .child(
                v_flex()
                    .flex_1()
                    .min_h_0()
                    .py_2()
                    .font_family("Cascadia Mono")
                    .text_size(px(13.))
                    .children(head)
                    .child(
                        uniform_list("pe-rows", n, move |range, _window, _cx| range.map(|i| draw(&lines[i], widths, &colors)).collect::<Vec<_>>())
                            .track_scroll(&self.scroll)
                            .flex_1(),
                    ),
            )
            .into_any_element()
    }
}

#[cfg(test)]
mod tests {
    // (by name: `super::*` brings gpui's own `test` along)
    use super::{Line, imports, load, sections};
    use rf_core::pe::{Import, Pe, Section};
    use std::path::Path;

    #[test]
    fn packed_and_writable_code_sections_are_marked() {
        let s = |entropy: f32, flags: u32| Section { name: "x".into(), rva: 0, virtual_size: 0, raw_offset: 0, raw_size: 0, flags, entropy };
        let pe = Pe { sections: vec![s(6.4, 0x6000_0000), s(7.9, 0x4000_0000), s(5., 0xE000_0000)], ..Pe::default() };
        assert_eq!(sections(&pe).iter().map(|l| l.warn).collect::<Vec<_>>(), [false, true, true]);
    }

    #[test]
    fn imports_stand_under_their_library() {
        let pe = Pe { imports: vec![Import { dll: "a.dll".into(), delayed: true, functions: vec!["F".into()] }], ..Pe::default() };
        let lines = imports(&pe);
        assert_eq!(lines[0], Line::heading("a.dll (1) · delay-load".into()));
        assert_eq!(lines[1].cells, ["", "F"]);
    }

    /// A real program of this Windows, read through the same path the window uses.
    #[test]
    fn windows_own_library_opens() {
        let dir = std::env::var_os("SystemRoot").unwrap();
        let l = load(&Path::new(&dir).join("System32").join("version.dll")).unwrap();
        assert!(l.counts.iter().all(|&n| n > 0), "{:?}", l.counts);
        assert!(l.exports.iter().any(|x| x.cells[2] == "GetFileVersionInfoW"));
    }
}
