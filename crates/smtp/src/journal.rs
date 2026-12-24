//! Exchange envelope journaling. A journal report is a message whose text
//! lists the original's sender and every recipient, Bcc included, and whose
//! `message/rfc822` attachment is the original.
//!
//! The report comes from the tenant's own Exchange servers, but it quotes a
//! message anyone may have written, so everything here is bounded and a
//! report that does not read cleanly is an error, never a guess.
use mail_parser::{MessageParser, MessagePart, PartFlags};

/// Nesting `mail-parser` is trusted with, as in the parser worker and the
/// classify stage. The report itself adds one of each.
const MAX_MESSAGES: usize = 33;
const MAX_MULTIPARTS: usize = 513;
/// Report text read. A line per recipient at the longest address allowed is
/// under this for `MAX_RECIPIENTS` of them.
const MAX_REPORT_TEXT: usize = 4 * 1024 * 1024;
/// Recipients kept from one report.
pub const MAX_RECIPIENTS: usize = 5_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalItem {
    /// The message as it was sent.
    pub original: Vec<u8>,
    /// Empty for a bounce or other automatic mail (`<>`).
    pub sender: String,
    /// The mailboxes it reached: To, Cc, Bcc and anyone a group or a
    /// forwarding rule added. Lower case, each once.
    pub recipients: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum JournalError {
    #[error("the journal report is nested too deeply to read")]
    TooNested,
    #[error("the journal report has more header text than can be read")]
    TooManyHeaders,
    #[error("the journal report is not a MIME message")]
    NotMime,
    #[error("the journal report has no attached message")]
    NoOriginal,
    #[error("the journal report does not name a sender")]
    NoSender,
    #[error("the journal report does not name any recipient")]
    NoRecipients,
    #[error("the journal report names more than {MAX_RECIPIENTS} recipients")]
    TooManyRecipients,
}

pub fn unwrap_envelope_journal(raw: &[u8]) -> Result<JournalItem, JournalError> {
    if occurs_more_than(raw, b"multipart/", MAX_MULTIPARTS)
        || occurs_more_than(raw, b"message/rfc822", MAX_MESSAGES)
        || occurs_more_than(raw, b"message/global", MAX_MESSAGES)
    {
        return Err(JournalError::TooNested);
    }
    let report = MessageParser::new()
        .max_depth(MAX_MESSAGES + MAX_MULTIPARTS)
        .parse(raw)
        .ok_or(JournalError::NotMime)?;
    let has = |part: MessagePart, flag| part.flags().contains(flag);
    if report
        .parts()
        .any(|part| has(part, PartFlags::LIMIT_REACHED))
    {
        return Err(JournalError::TooNested);
    }
    let report = report.root();
    // A field left out may say how the original is encoded.
    if report
        .parts()
        .any(|part| has(part, PartFlags::HEADER_LIMIT))
    {
        return Err(JournalError::TooManyHeaders);
    }
    // The first attached message. With rights-managed mail Exchange attaches
    // a decrypted copy first and the protected original after it.
    let original = report
        .parts()
        // Declared a message but not parsed as one: still worth scanning.
        .find(|part| part.is_message() || is_message(part))
        .map(|part| part.decoded().into_owned())
        .filter(|original| !original.trim_ascii().is_empty())
        .ok_or(JournalError::NoOriginal)?;
    let text = report.body_text(0).unwrap_or_default();
    let (sender, recipients) = read_report(clip(&text, MAX_REPORT_TEXT))?;
    Ok(JournalItem {
        original,
        sender,
        recipients,
    })
}

fn is_message(part: &MessagePart) -> bool {
    part.content_type().is_some_and(|kind| {
        kind.ctype().eq_ignore_ascii_case("message")
            && kind.subtype().is_some_and(|sub| {
                sub.eq_ignore_ascii_case("rfc822") || sub.eq_ignore_ascii_case("global")
            })
    })
}

/// The report text: one `Label: value` per line. Exchange writes the sender
/// first, then `Subject:` and `Message-Id:`, then a line per recipient such as
/// `To: sam@a.example, Expanded: staff@a.example`, where the first address is
/// the mailbox and the second how the mail came to it.
///
/// Labels may be translated, so a line under a name not known here counts by
/// its place and shape: the first address is the sender, and an address with
/// no brackets after the message id is a recipient. The message id line ends
/// the part a stranger wrote, so a subject cannot add a recipient.
fn read_report(text: &str) -> Result<(String, Vec<String>), JournalError> {
    let mut sender: Option<String> = None;
    let mut recipients: Vec<String> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut past_message_id = false;
    for line in unfold(text) {
        let Some((label, value)) = line.split_once(':') else {
            continue;
        };
        let label = label.trim().to_lowercase();
        let value = value.trim();
        match label.as_str() {
            "message-id" => {
                past_message_id = true;
                continue;
            }
            "subject" | "on-behalf-of" | "label" | "sentutc" | "receivedutc" => continue,
            "sender" => {
                // Only the first: the original's subject cannot add another.
                if sender.is_none() {
                    sender = Some(match value {
                        "" | "<>" => String::new(),
                        _ => address(value).ok_or(JournalError::NoSender)?,
                    });
                }
                continue;
            }
            "to" | "cc" | "bcc" | "recipient" => {}
            _ if sender.is_none() => {
                sender = address(value);
                continue;
            }
            _ if value.starts_with('<') => {
                past_message_id = true;
                continue;
            }
            _ if !past_message_id => continue,
            _ => {}
        }
        let Some(found) = address(value) else {
            continue;
        };
        if seen.insert(found.clone()) {
            if recipients.len() == MAX_RECIPIENTS {
                return Err(JournalError::TooManyRecipients);
            }
            recipients.push(found);
        }
    }
    let sender = sender.ok_or(JournalError::NoSender)?;
    if recipients.is_empty() {
        return Err(JournalError::NoRecipients);
    }
    Ok((sender, recipients))
}

/// Lines, with those that start with white space joined to the one before.
fn unfold(text: &str) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    for line in text.lines() {
        match lines.last_mut() {
            Some(last) if line.starts_with([' ', '\t']) && !line.trim().is_empty() => {
                last.push(' ');
                last.push_str(line.trim());
            }
            _ => lines.push(line.trim_end().to_string()),
        }
    }
    lines
}

/// The address a value starts with, in any of `a@b`, `<a@b>`, `SMTP:a@b` and
/// `"Name" <a@b>`. Exchange's internal names (`/o=...`) are not addresses.
fn address(value: &str) -> Option<String> {
    // A quoted name may hold a comma.
    let unnamed = match value.strip_prefix('"').and_then(|v| v.split_once('"')) {
        Some((_, rest)) if rest.contains('<') => rest,
        _ => value,
    };
    let first = unnamed.split([',', ';']).next()?.trim();
    let first = match (first.rfind('<'), first.rfind('>')) {
        (Some(open), Some(close)) if open < close => &first[open + 1..close],
        _ => first,
    };
    let first = match first.get(..5) {
        Some(tag) if tag.eq_ignore_ascii_case("smtp:") => &first[5..],
        _ => first,
    };
    let found = first.trim_matches(|c: char| c == '"' || c == '\'' || c.is_whitespace());
    crate::delivery::client::valid_path(found).then(|| found.to_lowercase())
}

fn clip(text: &str, max: usize) -> &str {
    if text.len() <= max {
        return text;
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// `needle` is lower case and does not overlap itself.
fn occurs_more_than(raw: &[u8], needle: &[u8], limit: usize) -> bool {
    let mut found = 0;
    let mut at = 0;
    while at + needle.len() <= raw.len() {
        if raw[at..at + needle.len()].eq_ignore_ascii_case(needle) {
            found += 1;
            if found > limit {
                return true;
            }
            at += needle.len();
        } else {
            at += 1;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    const REPORT: &[u8] = include_bytes!("../../../testdata/journal/report.eml");
    const ORIGINAL: &str = include_str!("../../../testdata/journal/original.eml");

    fn crlf(text: &str) -> String {
        text.replace("\r\n", "\n").replace('\n', "\r\n")
    }

    fn report(text: &str) -> Vec<u8> {
        crlf(&format!(
            "From: Microsoft Exchange <x@agency.example>\nMIME-Version: 1.0\n\
             X-MS-Journal-Report:\nContent-Type: multipart/mixed; boundary=\"j\"\n\n\
             --j\nContent-Type: text/plain; charset=\"utf-8\"\n\n{text}\n\
             --j\nContent-Type: message/rfc822\n\n{ORIGINAL}\n--j--\n"
        ))
        .into_bytes()
    }

    fn people(text: &str) -> (String, Vec<String>) {
        let item = unwrap_envelope_journal(&report(text)).unwrap();
        (item.sender, item.recipients)
    }

    /// Found by fuzzing: a message straight inside a message.
    #[test]
    fn journal_report_with_a_message_inside_a_message_is_read_or_refused() {
        let raw = b"R,t:\nContent-Type: multipart/mixed;\n\tboundary=\"_002_x_\"\n\n\
            --en--_002_x_\nContent-Type: message/rfc822\n\nContent-Type: message/rfc822\no\n\n\
            Sam,\n\n--_002_x_--";
        assert!(unwrap_envelope_journal(raw).is_err());
        let whole = include_bytes!("../../../testdata/mime/after_nested_message.eml");
        assert_eq!(
            unwrap_envelope_journal(whole),
            Err(JournalError::NoSender),
            "not a report, although it has an attached message"
        );
    }

    #[test]
    fn journal_original_is_not_taken_from_a_part_with_unread_headers() {
        let padding = "X-Pad: ".to_string() + &"a".repeat(900) + "\r\n";
        let raw = String::from_utf8(REPORT.to_vec()).unwrap().replacen(
            "Content-Type: message/rfc822",
            &format!(
                "Content-Type: message/rfc822\r\n{}X-Last: x",
                padding.repeat(1300)
            ),
            1,
        );
        assert_eq!(
            unwrap_envelope_journal(raw.as_bytes()),
            Err(JournalError::TooManyHeaders)
        );
    }

    /// #50: the committed fixture, as Exchange writes one.
    #[test]
    fn journal_fixture_unwraps_to_the_original_and_its_recipients() {
        let raw = crlf(std::str::from_utf8(REPORT).unwrap());
        let item = unwrap_envelope_journal(raw.as_bytes()).unwrap();
        assert_eq!(item.sender, "accounts@supplier.example");
        assert_eq!(
            item.recipients,
            [
                "sam@agency.example",
                "kim@agency.example",
                "lee@agency.example",
                "audit@agency.example",
                "jo@agency.example",
            ]
        );
        let original = crlf(ORIGINAL);
        assert_eq!(
            String::from_utf8(item.original).unwrap().trim_end(),
            original.trim_end()
        );
    }

    #[test]
    fn journal_original_in_base64_is_decoded() {
        use base64::Engine;
        let original = crlf(ORIGINAL);
        let encoded = base64::engine::general_purpose::STANDARD.encode(&original);
        let raw = crlf(&format!(
            "MIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=j\n\n--j\n\
             Content-Type: text/plain\n\nSender: a@b.example\nTo: c@d.example\n\n--j\n\
             Content-Type: message/rfc822\nContent-Transfer-Encoding: base64\n\n{encoded}\n--j--\n"
        ));
        let item = unwrap_envelope_journal(raw.as_bytes()).unwrap();
        assert_eq!(item.original, original.as_bytes());
    }

    #[test]
    fn journal_recipient_forms() {
        let (sender, recipients) = people(
            "Sender: \"Pat, Payroll\" <Pat@Agency.example>\nOn-Behalf-Of: boss@agency.example\n\
             Subject: To: nobody@agency.example\nMessage-Id: <1@agency.example>\n\
             To: a@x.example, Expanded: staff@x.example\nCc: <b@x.example>\n\
             Bcc: SMTP:c@x.example, Forwarded: d@x.example\nRecipient: e@x.example\n\
             To: A@X.example\nTo: /o=Org/cn=Recipients/cn=f\n",
        );
        // `/o=...` is a name inside Exchange, not an address.
        assert_eq!(sender, "pat@agency.example");
        assert_eq!(
            recipients,
            ["a@x.example", "b@x.example", "c@x.example", "e@x.example"]
        );
    }

    #[test]
    fn journal_folded_and_translated_labels() {
        let (sender, recipients) = people(
            "Absender: pat@agency.example\nBetreff: victim@x.example\nNachrichten-ID: <1@agency.example>\n\
             An: a@x.example,\n\tErweitert: staff@x.example\nAn:\n b@x.example\n\
             \u{5bc6}\u{9001}: c@x.example\n",
        );
        assert_eq!(sender, "pat@agency.example");
        assert_eq!(recipients, ["a@x.example", "b@x.example", "c@x.example"]);
    }

    #[test]
    fn journal_of_a_bounce_has_an_empty_sender() {
        for value in ["", "<>"] {
            let (sender, recipients) = people(&format!("Sender: {value}\nTo: a@x.example\n"));
            assert_eq!((sender.as_str(), recipients.len()), ("", 1));
        }
    }

    #[test]
    fn journal_reports_that_do_not_read_are_errors() {
        let bare = crlf("Subject: hi\n\nSender: a@b.example\nTo: c@d.example\n");
        assert_eq!(
            unwrap_envelope_journal(bare.as_bytes()),
            Err(JournalError::NoOriginal)
        );
        assert_eq!(unwrap_envelope_journal(b""), Err(JournalError::NotMime));
        for (text, want) in [
            ("", JournalError::NoSender),
            ("nothing to see\n", JournalError::NoSender),
            (
                "Sender: not an address\nTo: a@x.example\n",
                JournalError::NoSender,
            ),
            (
                "Sender: a@x.example\nSubject: hi\n",
                JournalError::NoRecipients,
            ),
        ] {
            assert_eq!(unwrap_envelope_journal(&report(text)), Err(want), "{text}");
        }
        let many: String = (0..=MAX_RECIPIENTS)
            .map(|n| format!("To: u{n}@x.example\n"))
            .collect();
        assert_eq!(
            unwrap_envelope_journal(&report(&format!("Sender: a@x.example\n{many}"))),
            Err(JournalError::TooManyRecipients)
        );
    }

    /// Refused by the byte scan; just under it parses on a small stack.
    #[test]
    fn journal_nesting_is_bounded() {
        let nested = |depth: usize| {
            let mut raw = String::from(
                "MIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=j\n\n--j\n\
                 Content-Type: text/plain\n\nSender: a@b.example\nTo: c@d.example\n\n--j\n",
            );
            for _ in 0..depth {
                raw.push_str("Content-Type: message/rfc822\n\n");
            }
            raw.push_str("Subject: deep\n\nbody\n--j--\n");
            crlf(&raw).into_bytes()
        };
        assert_eq!(
            unwrap_envelope_journal(&nested(MAX_MESSAGES + 1)),
            Err(JournalError::TooNested)
        );
        let deep = nested(MAX_MESSAGES);
        std::thread::Builder::new()
            .stack_size(2 * 1024 * 1024)
            .spawn(move || unwrap_envelope_journal(&deep).map(|item| item.recipients))
            .unwrap()
            .join()
            .unwrap()
            .unwrap();
    }
}
