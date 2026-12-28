//! `content:word` where Windows' search index does not reach: the files themselves are read.
//!
//! Windows Search knows the contents only of the folders it indexes (the user's own, usually), so in a project folder on another
//! drive `content:` found nothing. Here the folder is walked by [`crate::search`] and each file's text looked through, in
//! the encoding it is in (UTF-8, UTF-16, an old code page). Binary files, very big ones and cloud files that are not on this PC are
//! left out: reading the last would download them. Blocking: call off the UI thread.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use rayon::prelude::*;
use rf_core::attrs;
use rf_core::entry::{contains_folded, fold_case};

use crate::search::{SearchHit, SearchQuery};

/// A log bigger than this is not read: one of them would hold up everything after it.
const FILE_MAX: u64 = 64 << 20;
/// A NUL this early in a file that is not UTF-16 makes it a binary one.
const SNIFF: usize = 8 << 10;

/// What a query asks of the names and of the contents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContentQuery {
    /// The rest of the query, for the names ("*.rs"); empty: every file.
    pub names: String,
    pub text: String,
}

/// Splits `*.rs content:"open file"`; `None` when no word of the query is a `content:` with something after it.
pub fn split(query: &str) -> Option<ContentQuery> {
    const KEYWORD: &str = "content:";
    let mut from = 0;
    let at = loop {
        let i = from + query.get(from..)?.to_ascii_lowercase().find(KEYWORD)?;
        if query[..i].chars().next_back().is_none_or(char::is_whitespace) {
            break i;
        }
        from = i + KEYWORD.len();
    };
    let rest = &query[at + KEYWORD.len()..];
    let (text, after) = match rest.strip_prefix('"') {
        Some(quoted) => quoted.split_once('"').unwrap_or((quoted, "")),
        None => rest.split_once(char::is_whitespace).unwrap_or((rest, "")),
    };
    let names = [query[..at].trim(), after.trim()].into_iter().filter(|s| !s.is_empty()).collect::<Vec<_>>().join(" ");
    (!text.trim().is_empty()).then(|| ContentQuery { names, text: text.to_string() })
}

/// Whether the text of `bytes` has `folded` (already case folded) in it.
fn has_text(bytes: &[u8], folded: &str) -> bool {
    let (encoding, bom) = rf_core::textload::detect(&bytes[..bytes.len().min(64 << 10)]);
    let utf16 = encoding == encoding_rs::UTF_16LE || encoding == encoding_rs::UTF_16BE;
    if !utf16 && bytes[..bytes.len().min(SNIFF)].contains(&0) {
        return false;
    }
    let (text, _) = encoding.decode_without_bom_handling(&bytes[bom.min(bytes.len())..]);
    contains_folded(&text, folded)
}

fn matches(path: &Path, folded: &str) -> bool {
    std::fs::read(path).is_ok_and(|b| has_text(&b, folded))
}

/// The files under `root` whose name fits `q.names` and whose text has `q.text`, up to `max`. Answers how many there were.
pub fn search(
    root: PathBuf,
    q: &ContentQuery,
    include_hidden: bool,
    max: usize,
    cancelled: &(dyn Fn() -> bool + Sync),
    on_batch: &mut dyn FnMut(Vec<SearchHit>),
) -> anyhow::Result<usize> {
    let folded = fold_case(&q.text);
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get()).clamp(2, 8);
    let pool = rayon::ThreadPoolBuilder::new().num_threads(threads).thread_name(|i| format!("rf-content-{i}")).build()?;
    let found = AtomicUsize::new(0);
    let full = AtomicBool::new(max == 0);
    let stop = || full.load(Ordering::Relaxed) || cancelled();
    // (the names' own limit would count files whose text does not fit)
    let names = SearchQuery { root, pattern: q.names.clone(), include_hidden, max_results: usize::MAX };
    crate::search::search(&names, &stop, &mut |hits| {
        let away = attrs::OFFLINE | attrs::RECALL_ON_OPEN | attrs::RECALL_ON_DATA_ACCESS;
        let mut fit: Vec<SearchHit> = pool.install(|| {
            hits.into_par_iter()
                .filter(|h| !h.entry.is_dir() && h.entry.attrs & away == 0 && (1..=FILE_MAX).contains(&h.entry.size))
                .filter(|h| !stop() && matches(&h.path, &folded))
                .collect()
        });
        fit.truncate(max.saturating_sub(found.load(Ordering::Relaxed)));
        if fit.is_empty() {
            return;
        }
        if found.fetch_add(fit.len(), Ordering::Relaxed) + fit.len() >= max {
            full.store(true, Ordering::Relaxed);
        }
        on_batch(fit);
    })?;
    Ok(found.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn q(names: &str, text: &str) -> Option<ContentQuery> {
        Some(ContentQuery { names: names.into(), text: text.into() })
    }

    #[test]
    fn the_query_is_taken_apart() {
        assert_eq!(split("content:word"), q("", "word"));
        assert_eq!(split("*.rs content:\"open file\" ext:rs"), q("*.rs ext:rs", "open file"));
        assert_eq!(split("Content:Привет"), q("", "Привет"));
        assert_eq!(split("mycontent:x content:y"), q("mycontent:x", "y"));
        for none in ["", "word", "content:", "content:\"\"", "mycontent:x", "İ word"] {
            assert_eq!(split(none), None, "{none:?}");
        }
    }

    #[test]
    fn files_are_found_by_their_text_in_any_encoding() {
        let root = std::env::temp_dir().join(format!("rf-content-{}", std::process::id()));
        std::fs::create_dir_all(root.join("sub")).unwrap();
        let put = |name: &str, bytes: &[u8]| std::fs::write(root.join(name), bytes).unwrap();
        let line = "Процедура ПриОткрытии() возвращает Истина, Конец процедуры и модуля";
        put("utf8.txt", line.as_bytes());
        put("sub/old.bsl", &encoding_rs::WINDOWS_1251.encode(line).0);
        put("wide.txt", &[0xFF, 0xFE].into_iter().chain(line.encode_utf16().flat_map(u16::to_le_bytes)).collect::<Vec<_>>());
        put("other.txt", b"nothing here");
        put("binary.bin", &[b"\0\0\x01".as_slice(), line.as_bytes()].concat());
        let run = |query: &str, max: usize| {
            let mut names = Vec::new();
            let n = search(root.clone(), &split(query).unwrap(), false, max, &|| false, &mut |hits| names.extend(hits.into_iter().map(|h| h.entry.name.to_string()))).unwrap();
            names.sort();
            assert_eq!(n, names.len());
            names
        };
        assert_eq!(run("content:приоткрытии", 100), ["old.bsl", "utf8.txt", "wide.txt"]);
        assert_eq!(run("*.txt content:ПриОткрытии", 100), ["utf8.txt", "wide.txt"]);
        assert_eq!(run("content:приоткрытии", 1).len(), 1);
        assert!(run("content:отсутствует", 100).is_empty());
        std::fs::remove_dir_all(&root).unwrap();
    }
}
