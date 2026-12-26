//! State and territory driver's licences. There is no check digit and the
//! formats overlap (NSW, QLD, WA, VIC, NT and ACT are 5 to 10 digits; SA and
//! TAS may lead with letters), so a token only matches with a context word.
//!
//! Matches contiguous values (`12345678`, `S12345`), zero-width obfuscated
//! values (`1234\u{200b}5678`), spaced or hyphenated numeric groups
//! (`1234 5678`, `123 456 78`, `123-456-789`), and hyphenated uppercase letter
//! prefixes (`AB-123456`), while rejecting common date and expiry shapes
//! (`12-05-2029`, `2029-05-12`, `05-2029`).
use super::{ignorable, DlpKind, Match, Scan, CONTEXT_BOOST};

const CONTEXT: &[&str] = &[
    "licence", "license", "driver", "drivers", "driver's", "driving", "dl", "lic",
];

struct Chunk {
    byte_start: usize,
    byte_end: usize,
    buf_start: usize,
    buf_end: usize,
    all_digits: bool,
    all_upper_alpha: bool,
    /// Single space or hyphen between this chunk and the previous chunk.
    sep_from_prev: Option<Sep>,
    /// Touching a non-ASCII letter on either side disqualifies the chunk.
    clean: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Sep {
    Space,
    Hyphen,
}

pub fn find(text: &str) -> Vec<Match> {
    find_in(&Scan::new(text))
}

pub fn find_in(scan: &Scan) -> Vec<Match> {
    let text = scan.text();
    let context = scan.context(CONTEXT);
    if !context.anywhere() {
        return Vec::new();
    }
    let (buf, chunks) = tokenise_chunks(text);
    let mut out = Vec::new();
    let mut i = 0;
    while i < chunks.len() {
        if let Some((advance, start, end)) = match_at(&buf, &chunks, i) {
            if context.near(start, end) {
                out.push(Match {
                    kind: DlpKind::DriverLicence,
                    start,
                    end,
                    confidence: 30 + CONTEXT_BOOST,
                });
                i += advance;
                continue;
            }
        }
        i += 1;
    }
    out
}

fn match_at(buf: &str, chunks: &[Chunk], i: usize) -> Option<(usize, usize, usize)> {
    let first = &chunks[i];
    if !first.clean {
        return None;
    }
    let first_str = &buf[first.buf_start..first.buf_end];
    // Try multi-chunk forms first so `123 456 78` is captured as one span
    // rather than stopping early on `123 456`.
    if i + 2 < chunks.len() {
        let b = &chunks[i + 1];
        let c = &chunks[i + 2];
        if b.clean && c.clean && b.sep_from_prev.is_some() && c.sep_from_prev.is_some() {
            let b_len = b.buf_end - b.buf_start;
            let c_len = c.buf_end - c.buf_start;
            let total = first_str.len() + b_len + c_len;
            if (6..=10).contains(&total) && b.all_digits && c.all_digits {
                if first.all_digits {
                    let shape = (first_str.len(), b_len, c_len);
                    let valid_three = (2..=4).contains(&shape.0)
                        && (2..=4).contains(&shape.1)
                        && (2..=4).contains(&shape.2)
                        && shape != (2, 2, 4)
                        && shape != (4, 2, 2);
                    if valid_three {
                        return Some((3, first.byte_start, c.byte_end));
                    }
                } else if first.all_upper_alpha
                    && first_str.len() <= 2
                    && b.sep_from_prev == Some(Sep::Hyphen)
                    && (3..=4).contains(&b_len)
                    && (3..=4).contains(&c_len)
                {
                    return Some((3, first.byte_start, c.byte_end));
                }
            }
        }
    }
    if i + 1 < chunks.len() {
        let b = &chunks[i + 1];
        if b.clean && b.sep_from_prev.is_some() && b.all_digits {
            let b_len = b.buf_end - b.buf_start;
            let total = first_str.len() + b_len;
            if (6..=10).contains(&total) {
                if first.all_digits
                    && (3..=5).contains(&first_str.len())
                    && (3..=5).contains(&b_len)
                {
                    return Some((2, first.byte_start, b.byte_end));
                }
                if first.all_upper_alpha
                    && first_str.len() <= 2
                    && b.sep_from_prev == Some(Sep::Hyphen)
                    && b_len >= 5
                {
                    return Some((2, first.byte_start, b.byte_end));
                }
            }
        }
    }
    if validate(first_str) {
        return Some((1, first.byte_start, first.byte_end));
    }
    None
}

fn tokenise_chunks(text: &str) -> (String, Vec<Chunk>) {
    let mut buf = String::new();
    let mut chunks = Vec::new();
    let mut in_chunk = false;
    let mut pending_sep: Option<Sep> = None;
    let mut sep_broken = false;
    let mut prev_non_ascii_alpha = false;
    for (at, ch) in text.char_indices() {
        if ignorable(ch) {
            continue;
        }
        if ch.is_ascii_alphanumeric() {
            if !in_chunk {
                let buf_start = buf.len();
                chunks.push(Chunk {
                    byte_start: at,
                    byte_end: at + 1,
                    buf_start,
                    buf_end: buf_start,
                    all_digits: true,
                    all_upper_alpha: true,
                    sep_from_prev: if sep_broken { None } else { pending_sep },
                    clean: !prev_non_ascii_alpha,
                });
                in_chunk = true;
            }
            buf.push(ch);
            if let Some(chunk) = chunks.last_mut() {
                chunk.byte_end = at + 1;
                chunk.buf_end = buf.len();
                chunk.all_digits &= ch.is_ascii_digit();
                chunk.all_upper_alpha &= ch.is_ascii_uppercase();
            }
            pending_sep = None;
            sep_broken = false;
            prev_non_ascii_alpha = false;
            continue;
        }
        let non_ascii_alpha = !ch.is_ascii() && ch.is_alphabetic();
        if in_chunk {
            if non_ascii_alpha {
                if let Some(chunk) = chunks.last_mut() {
                    chunk.clean = false;
                }
            }
            in_chunk = false;
            pending_sep = classify_sep(ch);
            sep_broken = pending_sep.is_none();
        } else if !sep_broken {
            // Only a single separator is permitted between licence chunks.
            sep_broken = true;
            pending_sep = None;
        }
        prev_non_ascii_alpha = non_ascii_alpha;
    }
    (buf, chunks)
}

fn classify_sep(ch: char) -> Option<Sep> {
    match ch {
        ' ' | '\u{a0}' => Some(Sep::Space),
        '-' | '\u{2010}'..='\u{2015}' | '\u{2212}' => Some(Sep::Hyphen),
        _ => None,
    }
}

/// Up to two leading letters, then digits, 6 to 10 characters in all.
pub fn validate(digits: &str) -> bool {
    let letters = digits
        .bytes()
        .take_while(|b| b.is_ascii_alphabetic())
        .count();
    letters <= 2
        && (6..=10).contains(&digits.len())
        && digits.len() - letters >= 5
        && digits.bytes().skip(letters).all(|b| b.is_ascii_digit())
}
