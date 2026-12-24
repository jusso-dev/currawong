//! Removes identifiers from text before it leaves the gateway.
//!
//! Every DLP detector runs, and every match goes whatever its confidence: a
//! number that merely might be a tax file number is not worth sending. Then
//! any other run of eight or more digits goes too, which covers bank
//! accounts, phone numbers and identifiers split by punctuation the
//! detectors do not treat as a separator.
use currawong_dlp::{detectors, DlpKind, Match};

/// Digits from which an unrecognised number is removed.
const MIN_NUMBER_DIGITS: usize = 8;
/// Characters other than letters and spaces allowed between two digits of one
/// number. Any amount of space may separate them.
const MAX_GAP_CHARS: usize = 5;

pub(super) fn redact(text: &str) -> String {
    let mut found: Vec<Match> = [
        detectors::card::find,
        detectors::medicare::find,
        detectors::tfn::find,
        detectors::abn::find,
        detectors::acn::find,
        detectors::licence::find,
    ]
    .iter()
    .flat_map(|find| find(text))
    .collect();
    // Overlapping matches become one span, named after the likeliest.
    found.sort_by_key(|m| m.start);
    let mut spans: Vec<Match> = Vec::new();
    for m in found {
        match spans.last_mut() {
            Some(last) if m.start < last.end => {
                last.end = last.end.max(m.end);
                if m.confidence > last.confidence {
                    (last.kind, last.confidence) = (m.kind, m.confidence);
                }
            }
            _ => spans.push(m),
        }
    }
    let mut out = String::with_capacity(text.len());
    let mut from = 0;
    for span in spans {
        out.push_str(&text[from..span.start]);
        out.push_str(marker(span.kind));
        from = span.end;
    }
    out.push_str(&text[from..]);
    remove_long_numbers(&out)
}

/// None of these contain a digit, so a marker never joins two numbers.
fn marker(kind: DlpKind) -> &'static str {
    match kind {
        DlpKind::Tfn => "[tfn removed]",
        DlpKind::Medicare => "[medicare number removed]",
        DlpKind::Abn => "[abn removed]",
        DlpKind::Acn => "[acn removed]",
        DlpKind::DriverLicence => "[licence number removed]",
        DlpKind::Card => "[card number removed]",
    }
}

fn remove_long_numbers(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    // The number being read: where it starts and ends, and its digits.
    let mut run: Option<(usize, usize, usize)> = None;
    let mut gap = 0;
    let mut copied = 0;
    let mut close = |run: Option<(usize, usize, usize)>, out: &mut String| {
        if let Some((start, end, digits)) = run {
            if digits >= MIN_NUMBER_DIGITS {
                out.push_str(&text[copied..start]);
                out.push_str("[number removed]");
                copied = end;
            }
        }
        copied
    };
    for (at, c) in text.char_indices() {
        // Any script's digits.
        if c.is_numeric() {
            let end = at + c.len_utf8();
            run = Some(match run {
                Some((start, _, digits)) => (start, end, digits + 1),
                None => (at, end, 1),
            });
            gap = 0;
        } else if run.is_some() {
            gap += usize::from(!c.is_whitespace());
            if c.is_alphabetic() || gap > MAX_GAP_CHARS {
                close(run.take(), &mut out);
            }
        }
    }
    let copied = close(run, &mut out);
    out.push_str(&text[copied..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Published samples: the ATO's TFN, a Medicare specimen and card test
    /// numbers.
    #[test]
    fn llm_redaction_removes_identifiers_however_they_are_written() {
        for (text, digits) in [
            ("TFN 123 456 782", "123456782"),
            ("tfn: 123-456-782.", "123456782"),
            ("123456782", "123456782"),
            ("Medicare 2123 45670 1", "2123456701"),
            ("medicare 2123-45670-1", "2123456701"),
            ("card 4111 1111 1111 1111", "4111111111111111"),
            ("4111-1111-1111-1111", "4111111111111111"),
            (
                "4111\u{200b}1111\u{200b}1111\u{200b}1111",
                "4111111111111111",
            ),
            ("4111(1111)*1111*1111", "4111111111111111"),
            ("4111\r\n1111\r\n1111\r\n1111", "4111111111111111"),
            ("ref123456782x", "123456782"),
            ("TFN 123      456      782", "123456782"),
            (
                "4111\n        1111\n        1111\n\t\t1111",
                "4111111111111111",
            ),
        ] {
            let out = redact(text);
            let left: String = out.chars().filter(char::is_ascii_digit).collect();
            assert!(left.is_empty(), "{text:?} -> {out:?}, {digits}");
            assert!(out.contains("removed]"), "{out:?}");
        }
        // Fullwidth digits.
        let wide: String = "4111111111111111"
            .chars()
            .map(|c| char::from_u32(c as u32 - 0x30 + 0xff10).unwrap())
            .collect();
        assert!(!redact(&wide).chars().any(char::is_numeric));
    }

    #[test]
    fn llm_redaction_keeps_what_the_model_needs() {
        let text = "Please pay $48,500.00 by 5 pm Friday 24 December. Our new BSB is 062-000.";
        assert_eq!(redact(text), text);
        assert_eq!(
            redact("Account 1234 5678 at BSB 062-000, thanks"),
            "Account [number removed] at BSB 062-000, thanks"
        );
        assert_eq!(redact("no numbers — at all"), "no numbers — at all");
    }

    /// Two candidates overlap when numbers sit side by side. Neither may
    /// leave digits behind.
    #[test]
    fn llm_redaction_covers_overlapping_matches() {
        let out =
            redact("TFN 123 456 782 123 456 782 card 4111 1111 1111 1111 4111 1111 1111 1111");
        assert!(!out.chars().any(|c| c.is_ascii_digit()), "{out}");
    }
}
