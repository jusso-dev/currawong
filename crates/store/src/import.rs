//! Recipients from a file an Exchange administrator exports: one address per
//! line, or the CSV that `Get-Recipient ... | Export-Csv` writes. For
//! organisations whose directory Currawong cannot read.
use crate::{Recipient, RecipientDirectory, Result, StoreError};
use currawong_core::{config::normalise_domain, csv};
use serde::Serialize;
use std::collections::{BTreeMap, HashSet};

/// The directory source these entries are stored under.
pub const CSV_SOURCE: &str = "csv";
/// Room for some 300,000 mailboxes.
pub const MAX_IMPORT_BYTES: usize = 64 * 1024 * 1024;
/// `Get-Recipient` stops here unless told `-ResultSize Unlimited`.
const DEFAULT_RESULT_SIZE: usize = 1000;

/// Columns that hold the recipient's own addresses. Others, such as
/// `ExternalEmailAddress` and `ForwardingSmtpAddress`, hold someone else's.
const ADDRESS_COLUMNS: [&str; 8] = [
    "emailaddresses",
    "primarysmtpaddress",
    "windowsemailaddress",
    "proxyaddresses",
    "emailaddress",
    "email",
    "mail",
    "address",
];
const NAME_COLUMNS: [&str; 2] = ["displayname", "name"];

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct ImportReport {
    /// Addresses now in the directory from this source.
    pub addresses: usize,
    pub mailboxes: usize,
    /// Addresses left out because the tenant does not own their domain.
    pub other_domains: BTreeMap<String, usize>,
    /// Things to check before turning on `recipients.validate`.
    pub warnings: Vec<String>,
}

/// Replace the tenant's imported recipients with those in `file`. Only
/// addresses in `domains`, the ones the tenant owns, are stored: an entry for
/// another tenant's domain would make the directory answer for it. A file
/// with no usable address is an error and leaves the previous import alone.
pub fn import_recipients(
    directory: &RecipientDirectory,
    tenant: &str,
    domains: &[String],
    file: &[u8],
) -> Result<ImportReport> {
    let (recipients, mut report) = parse(domains, file).map_err(StoreError::Other)?;
    report.addresses = directory.replace(tenant, CSV_SOURCE, &recipients)?;
    Ok(report)
}

/// What [`import_recipients`] would store.
pub fn parse(
    domains: &[String],
    file: &[u8],
) -> std::result::Result<(Vec<Recipient>, ImportReport), String> {
    if file.len() > MAX_IMPORT_BYTES {
        return Err(format!(
            "the file is larger than {} MB",
            MAX_IMPORT_BYTES / 1024 / 1024
        ));
    }
    let owned: Vec<String> = domains.iter().map(|d| normalise_domain(d)).collect();
    let text = csv::decode(file);
    let records = csv::records(&text, csv::delimiter(&text));
    let columns = Columns::find(&records)?;
    let rows = if columns.header { 1.. } else { 0.. };
    let mut report = ImportReport::default();
    let mut found: Vec<Recipient> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut listed = 0;
    for record in records.get(rows).unwrap_or_default() {
        let addresses = columns.addresses(record);
        if addresses.is_empty() {
            continue;
        }
        listed += 1;
        // `SMTP:` in capitals marks the primary address. Without prefixes the
        // first address stands for the mailbox.
        let primary = addresses
            .iter()
            .find(|address| address.primary)
            .unwrap_or(&addresses[0])
            .address
            .clone();
        let mut stored = false;
        for Address { address, .. } in addresses {
            let domain = address.rsplit_once('@').map_or("", |(_, domain)| domain);
            if !owned.iter().any(|own| own == domain) {
                *report.other_domains.entry(domain.to_string()).or_default() += 1;
                continue;
            }
            stored = true;
            if !seen.insert(address.clone()) {
                continue;
            }
            found.push(Recipient {
                mailbox: primary.clone(),
                name: columns.name(record),
                ..Recipient::new(&address)
            });
        }
        report.mailboxes += usize::from(stored && columns.header);
    }
    if found.is_empty() {
        return Err(match report.other_domains.keys().next() {
            Some(other) => format!(
                "none of the addresses is in {}; the file has addresses in {other}",
                owned.join(", ")
            ),
            None => "the file has no email addresses".into(),
        });
    }
    if columns.header && listed == DEFAULT_RESULT_SIZE {
        report.warnings.push(
            "The file lists exactly 1000 recipients, which is where Get-Recipient stops by \
             default. Export again with -ResultSize Unlimited, or mail to the rest will be refused."
                .into(),
        );
    }
    for domain in &owned {
        let suffix = format!("@{domain}");
        if !found.iter().any(|entry| entry.address.ends_with(&suffix)) {
            report.warnings.push(format!(
                "The file has no address in {domain}, so its recipients are not checked."
            ));
        }
    }
    Ok((found, report))
}

struct Address {
    address: String,
    primary: bool,
}

/// Which fields of a record to read.
struct Columns {
    header: bool,
    /// Every field when there is no header.
    addresses: Option<Vec<usize>>,
    name: Option<usize>,
}

impl Columns {
    fn find(records: &[Vec<String>]) -> std::result::Result<Self, String> {
        let Some(first) = records.first() else {
            return Err("the file is empty".into());
        };
        let headless = Self {
            header: false,
            addresses: None,
            name: None,
        };
        if first.iter().any(|field| !read(field).is_empty()) {
            return Ok(headless);
        }
        let names: Vec<String> = first
            .iter()
            .map(|field| field.trim().to_ascii_lowercase())
            .collect();
        let addresses: Vec<usize> = (0..names.len())
            .filter(|i| ADDRESS_COLUMNS.contains(&names[*i].as_str()))
            .collect();
        if !addresses.is_empty() {
            return Ok(Self {
                header: true,
                addresses: Some(addresses),
                name: NAME_COLUMNS
                    .iter()
                    .find_map(|column| names.iter().position(|name| name == column)),
            });
        }
        if names.iter().any(|name| name == "length") {
            return Err(
                "the file holds text lengths, not addresses: Export-Csv does that to plain \
                 text. Use the export command from the wizard, or Set-Content in place of \
                 Export-Csv"
                    .into(),
            );
        }
        // `Select -Expand` printed to a file may start with other lines, such
        // as a title. With several columns, guessing could pick up addresses
        // that are not the recipient's own.
        if first.len() == 1 {
            return Ok(headless);
        }
        Err(format!(
            "no address column: expected EmailAddresses or PrimarySmtpAddress, found {}",
            first.join(", ")
        ))
    }

    fn addresses(&self, record: &[String]) -> Vec<Address> {
        match &self.addresses {
            Some(columns) => columns
                .iter()
                .filter_map(|column| record.get(*column))
                .flat_map(|field| read(field))
                .collect(),
            None => record.iter().flat_map(|field| read(field)).collect(),
        }
    }

    fn name(&self, record: &[String]) -> String {
        self.name
            .and_then(|column| record.get(column))
            .map(|name| name.trim().to_string())
            .unwrap_or_default()
    }
}

/// One item without the braces PowerShell prints around a list. Braces are
/// also legal in an address, as in `{ops}@agency.example`.
fn unwrap(item: &str) -> &str {
    let item = item.strip_suffix('}').unwrap_or(item);
    let opened = item.matches('{').count() > item.matches('}').count();
    item.strip_prefix('{').filter(|_| opened).unwrap_or(item)
}

/// The SMTP addresses in one field: a single address, or a list joined with
/// spaces, commas or semicolons, each perhaps with a proxy address prefix.
fn read(field: &str) -> Vec<Address> {
    field
        .split(|ch: char| ch.is_whitespace() || matches!(ch, ',' | ';'))
        .filter_map(|item| {
            let item = unwrap(item);
            let (address, primary) = match item.split_once(':') {
                Some((kind, address)) if kind.eq_ignore_ascii_case("smtp") => {
                    (address, kind == "SMTP")
                }
                // X500, SIP, EUM and others are not mail addresses.
                Some(_) => return None,
                None => (item, false),
            };
            let address = crate::recipients::normalise(address);
            let (local, domain) = address.rsplit_once('@')?;
            let valid = !local.is_empty() && !domain.is_empty() && !address.contains('"');
            valid.then_some(Address { address, primary })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Lookup, StateDb};

    fn owned() -> Vec<String> {
        vec!["Agency.example".into(), "health.agency.example".into()]
    }

    fn addresses(file: &[u8]) -> Vec<String> {
        let (found, _) = parse(&owned(), file).unwrap();
        let mut all: Vec<String> = found.into_iter().map(|r| r.address).collect();
        all.sort();
        all
    }

    const EXPORT: &str = "#TYPE Selected.Microsoft.Exchange.Data.Directory.Management.ReducedRecipient\r\n\
        \"PrimarySmtpAddress\",\"DisplayName\",\"ExternalEmailAddress\",\"EmailAddresses\"\r\n\
        \"Sam.Smith@agency.example\",\"Smith, Sam \"\"Sammy\"\"\",,\"smtp:sam@agency.example;SMTP:Sam.Smith@agency.example;X500:/o=Agency/cn=sam;sip:sam@agency.example;smtp:sam@agency.mail.example\"\r\n\
        \"kim@agency.example\",\"Kim\",\"SMTP:kim@home.example\",\"SMTP:kim@agency.example\"\r\n";

    #[test]
    fn an_export_csv_file_gives_mailboxes_aliases_and_names() {
        let (found, report) = parse(&owned(), EXPORT.as_bytes()).unwrap();
        let alias = found
            .iter()
            .find(|r| r.address == "sam@agency.example")
            .unwrap();
        assert_eq!(alias.mailbox, "sam.smith@agency.example");
        assert_eq!(alias.name, "Smith, Sam \"Sammy\"");
        assert_eq!(found.len(), 3);
        assert_eq!(report.mailboxes, 2);
        // Not an owned domain, and an external contact's column is not read.
        assert_eq!(
            report.other_domains,
            BTreeMap::from([("agency.mail.example".to_string(), 1)])
        );
        assert!(report.warnings.iter().any(|w| w.contains("health.agency")));
    }

    #[test]
    fn encodings_delimiters_and_plain_lists_read_alike() {
        let utf16 = |text: &str| -> Vec<u8> {
            let units = text.encode_utf16().flat_map(u16::to_le_bytes);
            [0xff, 0xfe].into_iter().chain(units).collect()
        };
        let want = addresses(EXPORT.as_bytes());
        let list = "SMTP:Sam.Smith@agency.example\r\nsmtp:sam@agency.example\r\n\
                    X500:/o=Agency\r\n\r\n<kim@agency.example>\r\n";
        for file in [
            utf16(EXPORT),
            [b"\xef\xbb\xbf", EXPORT.as_bytes()].concat(),
            list.as_bytes().to_vec(),
            utf16(list),
            // A title line first, as from a console transcript.
            format!("EmailAddresses\r\n{list}").into_bytes(),
            format!("Recipients of agency.example\r\n{list}").into_bytes(),
            b"Name;EmailAddresses\r\nSam;\"SMTP:sam.smith@agency.example smtp:sam@agency.example\"\r\nKim;kim@agency.example\r\n".to_vec(),
        ] {
            assert_eq!(addresses(&file), want);
        }
    }

    /// PowerShell prints a list in braces, which an address may also contain.
    #[test]
    fn braces_belong_to_the_address_unless_they_wrap_a_list() {
        for (file, want) in [
            ("{ops}@agency.example\r\n", vec!["{ops}@agency.example"]),
            (
                "PrimarySmtpAddress;EmailAddresses\r\n\
                 a{b}@agency.example;smtp:{ops}@agency.example smtp:sam@agency.example\r\n",
                vec![
                    "a{b}@agency.example",
                    "sam@agency.example",
                    "{ops}@agency.example",
                ],
            ),
            (
                "{smtp:{ops}@agency.example, SMTP:sam@agency.example}\r\n{kim@agency.example}\r\n",
                vec![
                    "kim@agency.example",
                    "sam@agency.example",
                    "{ops}@agency.example",
                ],
            ),
        ] {
            assert_eq!(addresses(file.as_bytes()), want, "{file}");
        }
    }

    #[test]
    fn a_file_that_would_mislead_is_refused_or_flagged() {
        for (file, needle) in [
            ("", "empty"),
            ("nothing here\r\n", "no email addresses"),
            ("\"Length\"\r\n\"31\"\r\n\"28\"\r\n", "text lengths"),
            (
                "Alias,ExternalEmailAddress\r\na,x@home.example\r\n",
                "no address column",
            ),
            ("Alias,Office\r\na,b\r\n", "no address column"),
            ("bob@elsewhere.example\r\n", "elsewhere.example"),
        ] {
            let err = parse(&owned(), file.as_bytes()).unwrap_err();
            assert!(err.contains(needle), "{file:?}: {err}");
        }
        let mut thousand = String::from("PrimarySmtpAddress\r\n");
        for n in 0..1000 {
            thousand.push_str(&format!("user{n}@agency.example\r\n"));
        }
        let (_, report) = parse(&owned(), thousand.as_bytes()).unwrap();
        assert!(report.warnings[0].contains("-ResultSize Unlimited"));
    }

    #[test]
    fn an_import_replaces_the_last_one_and_a_bad_file_changes_nothing() {
        let dir = RecipientDirectory::new(StateDb::in_memory().unwrap()).unwrap();
        let import = |file: &str| import_recipients(&dir, "agency", &owned(), file.as_bytes());
        assert_eq!(import(EXPORT).unwrap().addresses, 3);
        assert!(import("").is_err());
        assert!(matches!(
            dir.lookup("sam@agency.example").unwrap(),
            Lookup::Known { .. }
        ));
        assert_eq!(
            dir.lookup("nobody@agency.example").unwrap(),
            Lookup::Unknown
        );
        // Another tenant's domain is not covered by this tenant's file.
        import("kim@agency.example\r\nbob@rival.example\r\n").unwrap();
        assert_eq!(dir.lookup("ann@rival.example").unwrap(), Lookup::NoData);
        assert_eq!(dir.lookup("sam@agency.example").unwrap(), Lookup::Unknown);
    }
}
