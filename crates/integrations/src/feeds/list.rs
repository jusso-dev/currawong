//! Plain and CSV lists: one indicator per line, of any kind. URLhaus's CSV
//! dumps are read this way, with the URL in column 3.
use super::{
    indicator::{Guard, Indicator},
    FeedError, Skipped,
};
use std::collections::HashSet;

/// Lines longer than this hold no indicator we would accept.
const MAX_LINE: usize = 16 * 1024;

/// The usable indicators in `data`, at most `max`, first ones first. `column`
/// is the CSV column (from 1), or `None` for a plain list. Lines starting
/// with `#`, `;` or `//` are comments.
pub fn read(
    data: &[u8],
    column: Option<usize>,
    guard: &Guard,
    max: usize,
    skipped: &mut Skipped,
) -> Result<HashSet<Indicator>, FeedError> {
    let data = data.strip_prefix(b"\xef\xbb\xbf").unwrap_or(data);
    // A login or error page sent with status 200. Its script would otherwise
    // give up things like `window.location` as domains.
    if data.trim_ascii_start().starts_with(b"<") {
        return Err(FeedError::Response(
            "a web page came back, not a list".into(),
        ));
    }
    let mut found = HashSet::new();
    for line in data.split(|b| *b == b'\n') {
        let line = line.trim_ascii();
        let comments: [&[u8]; 3] = [b"#", b";", b"//"];
        if line.is_empty() || comments.iter().any(|mark| line.starts_with(mark)) {
            continue;
        }
        if found.len() >= max {
            skipped.over_limit += 1;
            continue;
        }
        match indicator(line, column) {
            None => skipped.malformed += 1,
            Some(indicator) => match guard.check(&indicator) {
                Ok(()) => {
                    found.insert(indicator);
                }
                Err(reason) => skipped.refuse(&indicator, reason),
            },
        }
    }
    Ok(found)
}

fn indicator(line: &[u8], column: Option<usize>) -> Option<Indicator> {
    if line.len() > MAX_LINE {
        return None;
    }
    let line = std::str::from_utf8(line).ok()?;
    match column {
        Some(column) => Indicator::detect(field(line, column)?.trim()),
        // Anything after the first word is a comment.
        None => Indicator::detect(line.split_whitespace().next()?),
    }
}

/// Field `column` of one CSV line (RFC 4180, without line breaks in quotes).
/// `None` when there are fewer fields or a quote is not closed.
fn field(line: &str, column: usize) -> Option<String> {
    let mut rest = Some(line);
    for _ in 1..column {
        rest = next_field(rest?)?.1;
    }
    next_field(rest?).map(|(value, _)| value)
}

/// The first field and what follows its comma, if there is one.
fn next_field(text: &str) -> Option<(String, Option<&str>)> {
    let Some(mut rest) = text.trim_start().strip_prefix('"') else {
        return Some(match text.split_once(',') {
            Some((value, rest)) => (value.to_string(), Some(rest)),
            None => (text.to_string(), None),
        });
    };
    let mut value = String::new();
    loop {
        let (inside, after) = rest.split_once('"')?;
        value.push_str(inside);
        match after.strip_prefix('"') {
            // A doubled quote is one quote.
            Some(more) => {
                value.push('"');
                rest = more;
            }
            None => {
                let after = after.trim_start();
                return match after.strip_prefix(',') {
                    Some(rest) => Some((value, Some(rest))),
                    None => after.is_empty().then_some((value, None)),
                };
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read_all(text: &str, column: Option<usize>, max: usize) -> (Vec<String>, Skipped) {
        let mut skipped = Skipped::default();
        let guard = Guard::new(["agency.example".into()]);
        let found = read(text.as_bytes(), column, &guard, max, &mut skipped).unwrap();
        let mut found: Vec<String> = found.into_iter().map(|i| i.value).collect();
        found.sort();
        (found, skipped)
    }

    #[test]
    fn feeds_plain_list_takes_one_indicator_per_line() {
        let (found, skipped) = read_all(
            "\u{feff}# comment\r\n; comment\r\n// comment\r\n\r\nevil.example  # seen today\r\n\
             http://bad.example/a#frag\r\n203.0.113.9\r\nevil.example\r\n\
             agency.example\r\ncom.au\r\nnot/a/domain\r\n",
            None,
            100,
        );
        assert_eq!(found, ["203.0.113.9", "bad.example/a", "evil.example"]);
        let counts = (skipped.own_domain, skipped.refused, skipped.malformed);
        assert_eq!(counts, (1, 1, 1));
    }

    /// The layout of a URLhaus dump, with example data.
    const URLHAUS: &str = "################\n\
        # abuse.ch URLhaus Database Dump (CSV - recent URLs) #\n\
        #\n# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter\n\
        \"1\",\"2026-12-24 01:00:05\",\"http://203.0.113.9:8080/i\",\"online\",\"\",\"malware_download\",\"elf,mozi\",\"https://urlhaus.abuse.ch/url/1/\",\"x\"\n\
        \"2\",\"2026-12-24 01:00:04\",\"https://evil.example/a,b\"\"c\",\"offline\",\"\",\"malware_download\",\"None\",\"https://urlhaus.abuse.ch/url/2/\",\"x\"\n";

    #[test]
    fn feeds_csv_reads_the_configured_column() {
        let (found, skipped) = read_all(URLHAUS, Some(3), 100);
        assert_eq!(found, ["203.0.113.9:8080/i", "evil.example/a,b%22c"]);
        assert_eq!(skipped, Skipped::default());
        // Another column holds nothing usable, and a column past the end too.
        assert_eq!(read_all(URLHAUS, Some(2), 100).1.malformed, 2);
        assert_eq!(read_all(URLHAUS, Some(99), 100).1.malformed, 2);
        let (found, skipped) = read_all("a, \"evil.example\" ,b\nx,\"open,c\n", Some(2), 100);
        assert_eq!(found, ["evil.example"]);
        assert_eq!(skipped.malformed, 1);
    }

    #[test]
    fn feeds_list_stops_at_its_limit_and_refuses_a_web_page() {
        let (found, skipped) = read_all("a.example\nb.example\nc.example\n", None, 2);
        assert_eq!(found, ["a.example", "b.example"]);
        assert_eq!(skipped.over_limit, 1);
        let page = b"\n<!doctype html><script>\nwindow.location='/login'\n</script>";
        let result = read(page, None, &Guard::default(), 10, &mut Skipped::default());
        assert!(matches!(result, Err(FeedError::Response(_))));
    }
}
