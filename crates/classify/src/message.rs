//! The parts of a message the classifiers read: decoded headers, sender
//! addresses, body text and links.
//!
//! This parses in the supervisor process, not in an isolated parser worker
//! (ADR 0002). Until extraction moves into the worker response, the input is
//! capped, deeply nested messages are refused before `mail-parser` sees them
//! (its recursion would overflow the stack and abort the process), and the
//! parse runs on its own thread with a large stack so a panic or a deep but
//! allowed message yields an empty view instead of taking down the pipeline.
use mail_parser::{
    AddressList, HeaderForm, HeaderName, HeaderValue, MessageParser, PartFlags, PartKind,
};
use regex::{bytes::Regex as BytesRegex, Regex};
use std::{collections::HashSet, sync::OnceLock};

/// Bytes of the raw message that are parsed. Later bytes are not classified.
pub const MAX_RAW_BYTES: usize = 4 * 1024 * 1024;
/// Embedded messages and multiparts allowed before the message is refused.
pub const MAX_EMBEDDED_MESSAGES: usize = 32;
pub const MAX_MULTIPARTS: usize = 512;
const PARSER_STACK_BYTES: usize = 64 * 1024 * 1024;
/// Body text kept for tokens and rules. Longer bodies are cut, not rejected.
const MAX_BODY_CHARS: usize = 64 * 1024;
/// Decoded header value kept for tokens and rules.
const MAX_HEADER_CHARS: usize = 64 * 1024;
/// Links are found in all text and HTML, up to the raw cap. Every distinct
/// host up to `MAX_HOSTS` is kept; `MAX_URLS` distinct links go to the URI
/// rules; at most `MAX_LINKS_SCANNED` distinct links are examined.
const MAX_URLS: usize = 512;
const MAX_HOSTS: usize = 10_000;
const MAX_LINKS_SCANNED: usize = 100_000;

#[derive(Debug, Clone, Default)]
pub struct MessageView {
    /// Header names and decoded values (RFC 2047), in message order.
    pub headers: Vec<(String, String)>,
    pub from: Vec<String>,
    /// Display names on From, decoded, in the same order as `from`.
    pub from_names: Vec<String>,
    pub reply_to: Vec<String>,
    pub body: String,
    /// The last `MAX_BODY_CHARS` of the text when the body is longer, so
    /// padding cannot push a request out of view. Empty otherwise.
    pub body_tail: String,
    pub urls: Vec<String>,
    /// Hosts of every link in the text and HTML bodies, first seen first.
    pub hosts: Vec<String>,
    /// The message was longer than `MAX_RAW_BYTES`, or had more header fields
    /// than the parser reads.
    pub truncated: bool,
    /// A link cap was reached, so some links were not checked.
    pub links_truncated: bool,
    /// Too deeply nested to parse safely. Nothing else is filled in.
    pub skipped: bool,
    /// The parser found no headers or panicked.
    pub failed: bool,
}

impl MessageView {
    pub fn parse(raw: &[u8]) -> Self {
        let truncated = raw.len() > MAX_RAW_BYTES;
        let raw = &raw[..raw.len().min(MAX_RAW_BYTES)];
        if too_nested(raw) {
            return Self {
                skipped: true,
                truncated,
                ..Self::default()
            };
        }
        let parsed = std::thread::scope(|scope| {
            std::thread::Builder::new()
                .name("classify-parse".into())
                .stack_size(PARSER_STACK_BYTES)
                .spawn_scoped(scope, || Self::parse_capped(raw))
                .ok()
                .and_then(|handle| handle.join().ok())
                .flatten()
        });
        let mut view = parsed.unwrap_or_else(|| Self {
            failed: true,
            ..Self::default()
        });
        view.truncated |= truncated;
        view
    }

    fn parse_capped(raw: &[u8]) -> Option<Self> {
        let message = MessageParser::new()
            .max_depth(MAX_EMBEDDED_MESSAGES + MAX_MULTIPARTS + 2)
            .max_parts(usize::MAX)
            .max_header_size(MAX_RAW_BYTES)
            .parse(raw)?;
        let truncated = message
            .parts()
            .any(|part| part.flags().contains(PartFlags::HEADER_LIMIT));
        let headers = message
            .headers()
            .iter()
            .map(|header| {
                let mut value = match (header.name(), header.value()) {
                    (
                        HeaderName::From
                        | HeaderName::ReplyTo
                        | HeaderName::To
                        | HeaderName::Cc
                        | HeaderName::Bcc,
                        HeaderValue::Address(address),
                    ) => address
                        .mailboxes()
                        .map(|addr| match (addr.name(), addr.address()) {
                            (Some(name), Some(address)) => format!("{name} <{address}>"),
                            (name, address) => name.or(address).unwrap_or_default().to_string(),
                        })
                        .collect::<Vec<_>>()
                        .join(", "),
                    (
                        HeaderName::Date | HeaderName::ContentType | HeaderName::ContentDisposition,
                        _,
                    ) => String::from_utf8_lossy(header.raw_value())
                        .trim()
                        .replace(['\r', '\n'], ""),
                    _ => header
                        .parse_as(HeaderForm::Text)
                        .value()
                        .as_text()
                        .unwrap_or_default()
                        .to_string(),
                };
                truncate(&mut value, MAX_HEADER_CHARS);
                (header.name().as_str().to_string(), value)
            })
            .collect();
        let addresses = |list: Option<AddressList>| -> Vec<String> {
            list.map(|list| {
                list.mailboxes()
                    .filter_map(|addr| addr.address())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default()
        };
        // Plain text and tag-stripped HTML go into `body` so HTML-only mail
        // and multipart/alternative messages with a benign text/plain stub
        // cannot hide BEC or spam payloads. Raw HTML is also scanned for
        // links so `href` targets are never lost.
        let mut body_full = String::new();
        for part in message.text_body() {
            if matches!(part.kind(), PartKind::Html) {
                continue;
            }
            if part.text_into(&mut body_full) {
                body_full.push('\n');
            }
        }
        let mut link_text = body_full.clone();
        for part in message.html_body() {
            let start = link_text.len();
            if part.text_into(&mut link_text) {
                let html = &link_text[start..];
                let stripped = strip_html_text(html);
                if !stripped.is_empty() {
                    body_full.push_str(&stripped);
                    body_full.push('\n');
                }
                link_text.push('\n');
            }
        }
        let mut body = body_full.clone();
        let body_tail = tail(&body_full, MAX_BODY_CHARS);
        truncate(&mut body, MAX_BODY_CHARS);
        let mut links_truncated = link_text.len() > MAX_RAW_BYTES;
        truncate(&mut link_text, MAX_RAW_BYTES);
        let (urls, hosts, capped) = links_in(&link_text);
        links_truncated |= capped;
        Some(Self {
            headers,
            from: addresses(message.from()),
            from_names: message
                .from()
                .map(|list| {
                    list.mailboxes()
                        .filter(|addr| addr.address().is_some())
                        .map(|addr| {
                            let mut name = addr.name().unwrap_or_default().to_string();
                            truncate(&mut name, MAX_HEADER_CHARS);
                            name
                        })
                        .collect()
                })
                .unwrap_or_default(),
            reply_to: addresses(message.reply_to()),
            body,
            body_tail,
            urls,
            hosts,
            truncated,
            links_truncated,
            skipped: false,
            failed: false,
        })
    }

    /// Values of every header called `name`, compared case-insensitively.
    pub fn header<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.headers
            .iter()
            .filter(move |(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

/// The first From address of a raw message, from its headers only.
pub fn from_address(raw: &[u8]) -> Option<String> {
    let head = &raw[..raw.len().min(MAX_RAW_BYTES)];
    let message = MessageParser::new()
        .max_header_size(MAX_RAW_BYTES)
        .parse_headers(head)?;
    let found = message
        .from()?
        .mailboxes()
        .find_map(|addr| addr.address())
        .map(|address| address.to_ascii_lowercase());
    found
}

/// The domain of an address, without a trailing `>` or dot.
pub fn address_domain(address: &str) -> Option<&str> {
    let (_, domain) = address.rsplit_once('@')?;
    let domain = domain.trim_end_matches(['>', '.']);
    (!domain.is_empty()).then_some(domain)
}

/// The lowercase host of an absolute http or https link.
pub fn url_host(link: &str) -> Option<String> {
    let url = url::Url::parse(link).ok()?;
    match url.host()? {
        url::Host::Domain(domain) => Some(domain.to_ascii_lowercase()),
        _ => None,
    }
}

/// Distinct links (capped for the URI rules), distinct hosts, and whether a cap hit.
fn links_in(text: &str) -> (Vec<String>, Vec<String>, bool) {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    let pattern =
        PATTERN.get_or_init(|| Regex::new(r#"(?i)https?://[^\s<>"'()\[\]]+"#).expect("url regex"));
    let mut urls = Vec::new();
    let mut seen_links = HashSet::new();
    let mut hosts = Vec::new();
    let mut seen_hosts = HashSet::new();
    let mut capped = false;
    for found in pattern.find_iter(text) {
        let link = found.as_str().trim_end_matches(['.', ',', ';']);
        if seen_links.contains(link) {
            continue;
        }
        if seen_links.len() >= MAX_LINKS_SCANNED {
            capped = true;
            break;
        }
        seen_links.insert(link.to_string());
        if urls.len() < MAX_URLS {
            urls.push(link.to_string());
        } else {
            capped = true;
        }
        if let Some(host) = url_host(link) {
            if !seen_hosts.contains(&host) {
                if hosts.len() < MAX_HOSTS {
                    seen_hosts.insert(host.clone());
                    hosts.push(host);
                } else {
                    capped = true;
                }
            }
        }
    }
    (urls, hosts, capped)
}

/// More embedded messages or multiparts than `mail-parser` can safely recurse into.
pub fn too_nested(raw: &[u8]) -> bool {
    static EMBEDDED: OnceLock<BytesRegex> = OnceLock::new();
    static MULTIPART: OnceLock<BytesRegex> = OnceLock::new();
    let embedded =
        EMBEDDED.get_or_init(|| BytesRegex::new(r"(?i)message/(rfc822|global)").expect("regex"));
    let multipart = MULTIPART.get_or_init(|| BytesRegex::new(r"(?i)multipart/").expect("regex"));
    embedded.find_iter(raw).nth(MAX_EMBEDDED_MESSAGES).is_some()
        || multipart.find_iter(raw).nth(MAX_MULTIPARTS).is_some()
}

fn tail(text: &str, max: usize) -> String {
    if text.len() <= max {
        return String::new();
    }
    let mut start = text.len() - max;
    while !text.is_char_boundary(start) {
        start += 1;
    }
    text[start..].to_string()
}

fn truncate(text: &mut String, max: usize) {
    if text.len() > max {
        let mut end = max;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    }
}

/// Linear-time HTML-to-text extractor for classification. Drops `<style>` and
/// `<script>` blocks and HTML comments (so comment/span splitting cannot break
/// phrases), inserts newlines on block/break tags, and decodes common named
/// and numeric entities.
fn strip_html_text(html: &str) -> String {
    let capped = if html.len() > MAX_RAW_BYTES {
        let mut end = MAX_RAW_BYTES;
        while !html.is_char_boundary(end) {
            end -= 1;
        }
        &html[..end]
    } else {
        html
    };
    let mut out = String::with_capacity(capped.len().min(MAX_BODY_CHARS));
    let mut rest = capped;
    let mut hidden_tag: Option<&str> = None;
    while let Some(open) = rest.find('<') {
        if hidden_tag.is_none() {
            out.push_str(&rest[..open]);
        }
        let tail = &rest[open..];
        if let Some(after_comment) = tail.strip_prefix("<!--") {
            rest = match after_comment.find("-->") {
                Some(end) => &after_comment[end + 3..],
                None => "",
            };
            continue;
        }
        match html_tag_end(&tail[1..]) {
            Some(len) => {
                let tag = &tail[1..1 + len];
                let closing = tag.trim_start().starts_with('/');
                let name = tag
                    .trim_start()
                    .trim_start_matches('/')
                    .split(|c: char| c.is_whitespace() || c == '/' || c == '>')
                    .next()
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if let Some(active) = hidden_tag {
                    if closing && name == active {
                        hidden_tag = None;
                    }
                } else if !closing && matches!(name.as_str(), "style" | "script") {
                    hidden_tag = Some(if name == "style" { "style" } else { "script" });
                } else if !out.is_empty()
                    && !out.ends_with('\n')
                    && matches!(
                        name.as_str(),
                        "p" | "br"
                            | "div"
                            | "td"
                            | "th"
                            | "tr"
                            | "li"
                            | "table"
                            | "hr"
                            | "h1"
                            | "h2"
                            | "h3"
                            | "h4"
                            | "h5"
                            | "h6"
                            | "section"
                            | "article"
                            | "header"
                            | "footer"
                            | "blockquote"
                            | "pre"
                    )
                {
                    out.push('\n');
                }
                rest = &tail[len + 2..];
            }
            None => {
                if hidden_tag.is_none() {
                    out.push('<');
                }
                rest = &tail[1..];
            }
        }
        if out.len() >= MAX_RAW_BYTES {
            break;
        }
    }
    if hidden_tag.is_none() && out.len() < MAX_RAW_BYTES {
        out.push_str(rest);
    }
    decode_html_entities(&out)
}

fn html_tag_end(text: &str) -> Option<usize> {
    let first = text.bytes().next()?;
    if !(first.is_ascii_alphabetic() || matches!(first, b'/' | b'!' | b'?')) {
        return None;
    }
    let mut quote: Option<u8> = None;
    for (i, b) in text.bytes().enumerate() {
        match (quote, b) {
            (_, b'<') => return None,
            (None, b'>') => return Some(i),
            (None, b'"' | b'\'') => quote = Some(b),
            (Some(q), _) if b == q => quote = None,
            _ => {}
        }
    }
    None
}

fn decode_html_entities(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let tail = &rest[amp..];
        let decoded = tail.as_bytes()[1..]
            .iter()
            .take(11)
            .position(|b| *b == b';')
            .and_then(|semi| html_entity(tail.get(1..1 + semi)?).map(|c| (c, semi + 2)));
        match decoded {
            Some((c, len)) => {
                out.push(c);
                rest = &tail[len..];
            }
            None => {
                out.push('&');
                rest = &tail[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

fn html_entity(name: &str) -> Option<char> {
    if let Some(hex) = name.strip_prefix("#x").or_else(|| name.strip_prefix("#X")) {
        return u32::from_str_radix(hex, 16).ok().and_then(char::from_u32);
    }
    if let Some(dec) = name.strip_prefix('#') {
        return dec.parse().ok().and_then(char::from_u32);
    }
    match name {
        "nbsp" => Some(' '),
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_senders_body_and_links() {
        let raw = b"From: Pay Desk <pay@c0mmbank.com.au>\r\nReply-To: refunds@example.test\r\nSubject: Refund\r\n\r\nClaim at https://c0mmbank.com.au/login. Thanks\r\n";
        let view = MessageView::parse(raw);
        assert_eq!(view.from, vec!["pay@c0mmbank.com.au"]);
        assert_eq!(view.reply_to, vec!["refunds@example.test"]);
        assert_eq!(view.header("subject").next(), Some("Refund"));
        assert_eq!(view.urls, vec!["https://c0mmbank.com.au/login"]);
        assert_eq!(view.hosts, vec!["c0mmbank.com.au"]);
        assert_eq!(address_domain("<a@ato.gov.au.>"), Some("ato.gov.au"));
    }

    #[test]
    fn encoded_headers_are_decoded() {
        // "You have won a prize" in base64 and quoted-printable encoded words.
        let raw = b"From: =?utf-8?q?Prize_Desk?= <a@example.test>\r\nSubject: =?utf-8?b?WW91IGhhdmUgd29uIGEgcHJpemU=?=\r\nX-Mailer: =?utf-8?q?Bulk_Mail?=\r\n\r\nhi\r\n";
        let view = MessageView::parse(raw);
        assert_eq!(view.header("Subject").next(), Some("You have won a prize"));
        assert_eq!(view.header("x-mailer").next(), Some("Bulk Mail"));
        assert_eq!(
            view.header("from").next(),
            Some("Prize Desk <a@example.test>")
        );
    }

    #[test]
    fn html_hrefs_and_the_sixty_fifth_link_are_kept() {
        let mut body = String::new();
        for i in 0..200 {
            body.push_str(&format!("https://example.test/news/{i}\r\n"));
        }
        let raw = format!(
            "From: a@example.test\r\nSubject: news\r\nMIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\n{body}\r\n--b\r\nContent-Type: text/html\r\n\r\n<a href=\"https://c0mmbank.com.au/login\">Your bank</a>\r\n--b--\r\n"
        );
        let view = MessageView::parse(raw.as_bytes());
        assert!(
            view.hosts.contains(&"c0mmbank.com.au".to_string()),
            "{:?}",
            view.hosts
        );
        assert_eq!(view.hosts.len(), 2);
    }

    #[test]
    fn long_headers_are_read_and_too_many_are_reported() {
        let long = format!("X-Pad: {}\r\n", "a".repeat(900)).repeat(1300);
        let raw = format!("{long}From: a@example.test\r\nSubject: late\r\n\r\nhi\r\n");
        let view = MessageView::parse(raw.as_bytes());
        assert_eq!(view.header("Subject").collect::<Vec<_>>(), ["late"]);
        assert!(!view.truncated && view.from == ["a@example.test"]);
        let raw = format!("{}Subject: late\r\n\r\nhi\r\n", "X:\r\n".repeat(70_000));
        assert!(MessageView::parse(raw.as_bytes()).truncated);
    }

    #[test]
    fn oversized_input_is_capped() {
        let mut raw = b"From: a@example.test\r\nSubject: big\r\n\r\n".to_vec();
        raw.resize(MAX_RAW_BYTES + 4096, b'a');
        let view = MessageView::parse(&raw);
        assert!(view.truncated && !view.failed);
        assert_eq!(view.header("subject").next(), Some("big"));
        assert!(view.body.len() <= MAX_BODY_CHARS);
    }

    #[test]
    fn deeply_nested_messages_are_refused_before_parsing() {
        // 50,000 levels of message/rfc822 would overflow mail-parser's recursion.
        let mut raw = b"From: a@example.test\r\n".to_vec();
        for _ in 0..50_000 {
            raw.extend_from_slice(b"Content-Type: message/rfc822\r\n\r\n");
        }
        raw.extend_from_slice(b"Subject: inner\r\n\r\nhello\r\n");
        let view = MessageView::parse(&raw);
        assert!(view.skipped && view.headers.is_empty());

        // A message at the bound still parses.
        let mut raw = b"From: a@example.test\r\n".to_vec();
        for _ in 0..MAX_EMBEDDED_MESSAGES {
            raw.extend_from_slice(b"Content-Type: message/rfc822\r\n\r\n");
        }
        raw.extend_from_slice(b"Subject: inner\r\n\r\nhello\r\n");
        assert!(!MessageView::parse(&raw).skipped);
    }

    #[test]
    fn every_host_and_late_links_are_checked() {
        let mut body = String::new();
        for i in 0..600 {
            body.push_str(&format!("https://site{i}.example.test/\r\n"));
        }
        body.push_str("https://c0mmbank.com.au/login\r\n");
        let filler = "x".repeat(300 * 1024);
        let raw = format!(
            "From: a@example.test\r\nSubject: news\r\nMIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\n{body}\r\n--b\r\nContent-Type: text/html\r\n\r\n<p>{filler}</p><a href=\"https://westpak.com.au/x\">pay</a>\r\n--b--\r\n"
        );
        let view = MessageView::parse(raw.as_bytes());
        assert!(view.hosts.contains(&"c0mmbank.com.au".to_string()));
        assert!(view.hosts.contains(&"westpak.com.au".to_string()));
        assert_eq!(view.hosts.len(), 602);
        // More than MAX_URLS distinct links: the URI rules see a capped list.
        assert!(view.links_truncated);
    }

    #[test]
    fn long_header_values_are_capped() {
        let raw = format!(
            "From: a@example.test\r\nSubject: {}\r\n\r\nhi\r\n",
            "w ".repeat(100 * 1024)
        );
        let view = MessageView::parse(raw.as_bytes());
        let subject = view.header("subject").next().unwrap();
        assert!(subject.len() <= MAX_HEADER_CHARS && subject.len() > 1000);
    }

    #[test]
    fn html_only_and_stubbed_multipart_expose_stripped_body_text() {
        let html_only = b"From: a@example.test\r\nSubject: update\r\nMIME-Version: 1.0\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<style>.x{color:red}</style><p>Our b<!--x--><span>a</span>nk details have ch&#97;nged.</p><table><tr><td>BSB</td><td>062-000</td></tr></table>\r\n";
        let view = MessageView::parse(html_only);
        assert!(
            view.body.contains("Our bank details have changed."),
            "{:?}",
            view.body
        );
        assert!(view.body.contains("BSB\n062-000"), "{:?}", view.body);
        assert!(!view.body.contains("color:red"), "{:?}", view.body);

        let stubbed = b"From: a@example.test\r\nSubject: update\r\nMIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nPlease view this email in HTML.\r\n--b\r\nContent-Type: text/html\r\n\r\n<p>New bank details: BSB 062-000 Account 12345678</p>\r\n--b--\r\n";
        let view = MessageView::parse(stubbed);
        assert!(view.body.contains("New bank details"), "{:?}", view.body);
    }

    #[test]
    fn from_address_reads_past_large_padding_headers() {
        let long = format!("X-Pad: {}\r\n", "a".repeat(900)).repeat(1300);
        let raw = format!("{long}From: Late <late@example.test>\r\nSubject: hi\r\n\r\nhi\r\n");
        assert_eq!(
            from_address(raw.as_bytes()).as_deref(),
            Some("late@example.test")
        );
    }
}
