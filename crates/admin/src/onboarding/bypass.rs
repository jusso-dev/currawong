//! Is mail reaching Exchange around Currawong? The administrator runs
//! [`BYPASS_COMMAND`] and pastes what it prints; this finds the internet
//! addresses in it that are not Currawong's.
use currawong_core::csv;
use ipnet::IpNet;
use serde::Serialize;
use std::{collections::BTreeMap, net::IpAddr};

/// Messages the Exchange servers took over SMTP in the last day, other than
/// through a Currawong connector, counted by source address. CSV, because a
/// table cuts long IPv6 addresses short.
pub const BYPASS_COMMAND: &str = "Get-TransportService | Get-MessageTrackingLog -EventId RECEIVE \
    -Start (Get-Date).AddHours(-24) -ResultSize Unlimited | Where-Object { $_.ConnectorId \
    -notlike '*Currawong*' -and $_.Source -eq 'SMTP' } | Group-Object ClientIp | Select-Object \
    Count,Name | ConvertTo-Csv -NoTypeInformation";

/// Lines quoted back to the administrator, at most.
const MAX_UNREADABLE: usize = 20;
/// A shorter piece of the command could be something else.
const SHORTEST_PIECE: usize = 10;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct Source {
    #[schema(value_type = String)]
    pub address: IpAddr,
    pub messages: u64,
}

/// Each list has the busiest address first.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct BypassReport {
    /// Internet hosts that delivered straight to Exchange.
    pub bypassing: Vec<Source>,
    /// Private addresses and the organisation's own ranges: applications,
    /// devices and the Exchange servers themselves.
    pub internal: Vec<Source>,
    /// Currawong's addresses, using some other connector: "Currawong Inbound"
    /// is missing on a server or does not list this address.
    pub currawong: Vec<Source>,
    /// Rows with no whole address, as a table prints a long IPv6 one.
    pub unreadable: Vec<String>,
}

impl BypassReport {
    /// Everything pasted was understood, and none of it is a bypass.
    pub fn clean(&self) -> bool {
        self.bypassing.is_empty() && self.unreadable.is_empty()
    }
}

/// Read pasted output: the CSV of [`BYPASS_COMMAND`], or the table that
/// `group ClientIp` prints on its own. Nothing pasted is a clean report,
/// since the command prints nothing when there is nothing to find. `internal`
/// is the organisation's own public ranges, such as the tenant's
/// `trusted_cidrs`.
pub fn check_bypass(pasted: &str, currawong: &[IpAddr], internal: &[IpNet]) -> BypassReport {
    let mut report = BypassReport::default();
    let mut counts: BTreeMap<IpAddr, u64> = BTreeMap::new();
    let rows = csv_rows(pasted).unwrap_or_else(|| table_rows(pasted));
    for row in rows {
        match row {
            Ok((address, messages)) => {
                let count = counts.entry(address).or_default();
                *count = count.saturating_add(messages);
            }
            Err(line) if report.unreadable.len() < MAX_UNREADABLE => {
                report.unreadable.push(line.chars().take(200).collect());
            }
            Err(_) => {}
        }
    }
    for (address, messages) in counts {
        let list = if currawong.iter().any(|ip| ip.to_canonical() == address) {
            &mut report.currawong
        } else if is_private(address) || internal.iter().any(|net| net.contains(&address)) {
            &mut report.internal
        } else {
            &mut report.bypassing
        };
        list.push(Source { address, messages });
    }
    for list in [
        &mut report.bypassing,
        &mut report.internal,
        &mut report.currawong,
    ] {
        list.sort_by_key(|source| std::cmp::Reverse(source.messages));
    }
    report
}

/// An address and its count, or a line that has none.
type Row = Result<(IpAddr, u64), String>;

/// `None` when the text is not CSV with `Count` and `Name` columns.
fn csv_rows(text: &str) -> Option<Vec<Row>> {
    let start = text.find("\"Count\"").or_else(|| text.find("Count,"));
    // `Export-Csv` of the groups themselves puts "Values" first.
    let start = start.map(|at| text[..at].rfind('\n').map_or(0, |line| line + 1))?;
    let (before, text) = text.split_at(start);
    let mut records = csv::records(text, csv::delimiter(text)).into_iter();
    let header = records.next()?;
    let column = |name: &str| {
        header
            .iter()
            .position(|h| h.trim().eq_ignore_ascii_case(name))
    };
    let (count, name) = (column("Count")?, column("Name")?);
    // An error from one server comes before the counts from the others.
    let errors = before
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with("#TYPE") && !is_prompt(line))
        .map(|line| Err(line.to_string()));
    let rows = records
        .filter(|record| !is_prompt(&record.join(",")))
        .map(|record| {
            let field = |i: usize| record.get(i).map_or("", |field| field.trim());
            match (field(count).parse(), address(field(name))) {
                (Ok(messages), Some(address)) => Ok((address, messages)),
                _ => Err(record.join(",")),
            }
        });
    Some(errors.chain(rows).collect())
}

/// `Count Name Group` as `Format-Table` lays it out.
fn table_rows(text: &str) -> Vec<Row> {
    text.lines()
        .map(str::trim)
        .filter(|line| {
            let heading = line.starts_with("Count") || line.starts_with("---");
            !line.is_empty() && !heading && !is_prompt(line)
        })
        .map(|line| {
            let mut words = line.split_whitespace();
            let count = words.next().and_then(|word| word.parse().ok());
            match (count, words.next().and_then(address)) {
                (Some(messages), Some(address)) => Ok((address, messages)),
                _ => Err(line.to_string()),
            }
        })
        .collect()
}

/// The command itself, perhaps wrapped by the window, or the shell prompt,
/// copied along with the output. An error that names the command is neither.
fn is_prompt(line: &str) -> bool {
    let line = line.trim();
    line.starts_with("[PS]")
        || line.starts_with("PS ")
        || line.starts_with(">>")
        || line.contains("Get-MessageTrackingLog -")
        || (line.len() >= SHORTEST_PIECE && BYPASS_COMMAND.contains(line))
}

fn address(text: &str) -> Option<IpAddr> {
    let text = text.split('%').next()?;
    text.parse::<IpAddr>().ok().map(|ip| ip.to_canonical())
}

/// Addresses that cannot be a host on the internet.
fn is_private(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || (a == 100 && (64..128).contains(&b))
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(pasted: &str) -> BypassReport {
        check_bypass(
            pasted,
            &["203.0.113.10".parse().unwrap()],
            &["198.51.100.0/24".parse().unwrap()],
        )
    }

    fn list(sources: &[Source]) -> Vec<(String, u64)> {
        sources
            .iter()
            .map(|s| (s.address.to_string(), s.messages))
            .collect()
    }

    #[test]
    fn a_pasted_table_flags_only_internet_hosts_that_are_not_currawong() {
        let report = check(
            "[PS] C:\\Windows\\system32>Get-MessageTrackingLog -EventId RECEIVE | group ClientIp\r\n\
             \r\nCount Name                      Group\r\n\
             ----- ----                      -----\r\n\
             \x20  12 192.0.2.77                {Microsoft.Exchange.Management.TransportLogSearch...\r\n\
             \x20 340 10.1.1.4                  {Microsoft.Exchange.Management.TransportLogSearch...\r\n\
             \x20   3 198.51.100.9              {Microsoft.Exchange.Management.TransportLogSearch...\r\n\
             \x20   8 203.0.113.10              {Microsoft.Exchange.Management.TransportLogSearch...\r\n\
             \x20 900 2001:db8:77::25           {Microsoft.Exchange.Management.TransportLogSearch...\r\n\r\n",
        );
        assert_eq!(
            list(&report.bypassing),
            [("2001:db8:77::25".into(), 900), ("192.0.2.77".into(), 12)]
        );
        assert_eq!(
            list(&report.internal),
            [("10.1.1.4".into(), 340), ("198.51.100.9".into(), 3)]
        );
        assert_eq!(list(&report.currawong), [("203.0.113.10".into(), 8)]);
        assert!(report.unreadable.is_empty() && !report.clean());
    }

    #[test]
    fn csv_output_reads_the_same_in_each_shape() {
        for pasted in [
            "\"Count\",\"Name\"\r\n\"12\",\"192.0.2.77\"\r\n\"3\",\"10.1.1.4\"\r\n",
            "Count,Name\n12,192.0.2.77\n3,10.1.1.4\n",
            "[PS] C:\\>...\r\n\"Count\",\"Name\"\r\n\"12\",\"::ffff:192.0.2.77\"\r\n\"3\",\"10.1.1.4\"\r\n[PS] C:\\>\r\n",
            "#TYPE Microsoft.PowerShell.Commands.GroupInfo\n\"Values\",\"Count\",\"Group\",\"Name\"\n\
             \"System.Collections.ArrayList\",\"10\",\"x, y\",\"192.0.2.77\"\n\
             \"System.Collections.ArrayList\",\"2\",\"x\",\"192.0.2.77\"\n\
             \"System.Collections.ArrayList\",\"3\",\"x\",\"10.1.1.4\"\n",
        ] {
            let report = check(pasted);
            assert_eq!(list(&report.bypassing), [("192.0.2.77".into(), 12)]);
            assert_eq!(list(&report.internal), [("10.1.1.4".into(), 3)]);
            assert!(report.unreadable.is_empty(), "{report:?}");
        }
    }

    #[test]
    fn nothing_pasted_is_clean_and_a_cut_off_address_is_not() {
        assert!(check(" \r\n").clean());
        assert!(check("Count Name\r\n----- ----\r\n    3 10.1.1.4\r\n").clean());
        for line in [
            "    7 2001:db8:1234:5678:9ab... {Microsoft.Exchange...}",
            "    7                           {Microsoft.Exchange...}",
            "Get-MessageTrackingLg : The term is not recognized",
            "Get-MessageTrackingLog : Access is denied",
        ] {
            let report = check(line);
            assert_eq!(report.unreadable, [line.trim()]);
            assert!(!report.clean());
        }
        // One server failed and the others answered.
        let report = check(&format!(
            "[PS] C:\\>Get-TransportService | \r\n{}\r\n\
             Get-MessageTrackingLog: The RPC server is unavailable on EXCH02\r\n\
             \"Count\",\"Name\"\r\n\"3\",\"10.1.1.4\"\r\n",
            &BYPASS_COMMAND[60..]
        ));
        assert_eq!(list(&report.internal), [("10.1.1.4".into(), 3)]);
        assert_eq!(
            report.unreadable,
            ["Get-MessageTrackingLog: The RPC server is unavailable on EXCH02"]
        );
        let flood = "not a row\n".repeat(1000);
        assert_eq!(check(&flood).unreadable.len(), MAX_UNREADABLE);
    }
}
