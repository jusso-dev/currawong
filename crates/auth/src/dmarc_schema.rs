//! RFC 9990 DMARC aggregate (RUA) report types, XML serialiser and RFC 5322
//! gzip attachment writer. Owned here so `mail-auth` can build without its
//! `report` feature (whose parser pulled in `zip` 8).
use flate2::{write::GzEncoder, Compression};
use mail_auth::{dmarc::Dmarc, DkimOutput, DmarcOutput, SpfOutput};
use mail_builder::{
    headers::{address::Address, text::Text},
    mime::make_boundary,
    MessageBuilder,
};
use serde::{Deserialize, Serialize};
use std::{
    borrow::Cow,
    fmt::{Display, Formatter, Write},
    io,
    net::IpAddr,
};

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DateRange {
    pub begin: u64,
    pub end: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ReportMetadata {
    pub org_name: String,
    pub email: String,
    pub extra_contact_info: Option<String>,
    pub report_id: String,
    pub date_range: DateRange,
    pub error: Vec<String>,
    #[serde(default)]
    pub generator: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum Alignment {
    Relaxed,
    Strict,
    #[default]
    Unspecified,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum Disposition {
    None,
    Quarantine,
    Reject,
    #[default]
    Unspecified,
}

#[derive(Debug, Hash, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ActionDisposition {
    None,
    Pass,
    Quarantine,
    Reject,
    #[default]
    Unspecified,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct PolicyPublished {
    pub domain: String,
    pub version_published: Option<f32>,
    pub adkim: Alignment,
    pub aspf: Alignment,
    pub p: Disposition,
    pub sp: Disposition,
    #[serde(default)]
    pub np: Disposition,
    pub testing: bool,
    #[serde(default)]
    pub discovery_method: Discovery,
    pub fo: Option<String>,
}

impl Eq for PolicyPublished {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum Discovery {
    Psl,
    Treewalk,
    #[default]
    Unspecified,
}

#[derive(Debug, Clone, Copy, Hash, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum DmarcResult {
    Pass,
    Fail,
    #[default]
    Unspecified,
}

#[derive(Debug, Clone, Copy, Hash, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum PolicyOverride {
    LocalPolicy,
    MailingList,
    PolicyTestMode,
    TrustedForwarder,
    #[default]
    Other,
}

#[derive(Debug, Clone, Hash, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PolicyOverrideReason {
    pub type_: PolicyOverride,
    pub comment: Option<String>,
}

#[derive(Debug, Clone, Hash, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PolicyEvaluated {
    pub disposition: ActionDisposition,
    pub dkim: DmarcResult,
    pub spf: DmarcResult,
    pub reason: Vec<PolicyOverrideReason>,
}

#[derive(Debug, Clone, Hash, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Row {
    pub source_ip: Option<IpAddr>,
    pub count: u32,
    pub policy_evaluated: PolicyEvaluated,
}

#[derive(Debug, Clone, Hash, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Extension {
    pub name: String,
    pub definition: String,
}

#[derive(Debug, Clone, Hash, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Identifier {
    pub envelope_to: Option<String>,
    pub envelope_from: String,
    pub header_from: String,
}

#[derive(Debug, Clone, Copy, Hash, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum DkimResult {
    #[default]
    None,
    Pass,
    Fail,
    Policy,
    Neutral,
    TempError,
    PermError,
}

#[derive(Debug, Clone, Hash, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DKIMAuthResult {
    pub domain: String,
    pub selector: String,
    pub result: DkimResult,
    pub human_result: Option<String>,
}

#[derive(Debug, Clone, Copy, Hash, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum SPFDomainScope {
    Helo,
    MailFrom,
    #[default]
    Unspecified,
}

#[derive(Debug, Clone, Copy, Hash, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum SpfResult {
    #[default]
    None,
    Neutral,
    Pass,
    Fail,
    SoftFail,
    TempError,
    PermError,
}

#[derive(Debug, Clone, Hash, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SPFAuthResult {
    pub domain: String,
    pub scope: SPFDomainScope,
    pub result: SpfResult,
    pub human_result: Option<String>,
}

#[derive(Debug, Clone, Hash, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AuthResult {
    pub dkim: Vec<DKIMAuthResult>,
    pub spf: Vec<SPFAuthResult>,
}

#[derive(Debug, Clone, Hash, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Record {
    pub row: Row,
    pub identifiers: Identifier,
    pub auth_results: AuthResult,
    pub extensions: Vec<Extension>,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct Report {
    pub version: f32,
    pub report_metadata: ReportMetadata,
    pub policy_published: PolicyPublished,
    pub record: Vec<Record>,
    pub extensions: Vec<Extension>,
}

impl Eq for Report {}

impl Report {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_version(mut self, version: f32) -> Self {
        self.version = version;
        self
    }

    pub fn with_org_name(mut self, org_name: impl Into<String>) -> Self {
        self.report_metadata.org_name = org_name.into();
        self
    }

    pub fn with_email(mut self, email: impl Into<String>) -> Self {
        self.report_metadata.email = email.into();
        self
    }

    pub fn report_id(&self) -> &str {
        &self.report_metadata.report_id
    }

    pub fn with_report_id(mut self, report_id: impl Into<String>) -> Self {
        self.report_metadata.report_id = report_id.into();
        self
    }

    pub fn date_range_begin(&self) -> u64 {
        self.report_metadata.date_range.begin
    }

    pub fn with_date_range_begin(mut self, date_range_begin: u64) -> Self {
        self.report_metadata.date_range.begin = date_range_begin;
        self
    }

    pub fn date_range_end(&self) -> u64 {
        self.report_metadata.date_range.end
    }

    pub fn with_date_range_end(mut self, date_range_end: u64) -> Self {
        self.report_metadata.date_range.end = date_range_end;
        self
    }

    pub fn with_error(mut self, error: impl Into<String>) -> Self {
        self.report_metadata.error.push(error.into());
        self
    }

    pub fn domain(&self) -> &str {
        &self.policy_published.domain
    }

    pub fn with_generator(mut self, generator: impl Into<String>) -> Self {
        self.report_metadata.generator = Some(generator.into());
        self
    }

    pub fn add_record(&mut self, record: Record) {
        self.record.push(record);
    }

    pub fn with_policy_published(mut self, policy_published: PolicyPublished) -> Self {
        self.policy_published = policy_published;
        self
    }

    pub fn write_rfc5322<'x>(
        &self,
        submitter: &'x str,
        from: impl Into<Address<'x>>,
        to: impl Iterator<Item = &'x str>,
        writer: impl io::Write,
    ) -> io::Result<()> {
        let xml = self.to_xml();
        let mut gz = GzEncoder::new(Vec::with_capacity(xml.len()), Compression::default());
        io::Write::write_all(&mut gz, xml.as_bytes())?;
        let compressed_bytes = gz.finish()?;

        MessageBuilder::new()
            .from(from)
            .to(Address::new_list(to.map(Into::into).collect()))
            .header("Auto-Submitted", Text::new("auto-generated"))
            .message_id(format!("{}@{}", make_boundary("."), submitter))
            .subject(format!(
                "Report Domain: {} Submitter: {} Report-ID: <{}>",
                self.domain(),
                submitter,
                self.report_id()
            ))
            .text_body(format!(
                concat!(
                    "DMARC aggregate report from {}\r\n\r\n",
                    "Report Domain: {}\r\n",
                    "Submitter: {}\r\n",
                    "Report-ID: {}\r\n",
                ),
                submitter,
                self.domain(),
                submitter,
                self.report_id()
            ))
            .attachment(
                "application/gzip",
                format!(
                    "{}!{}!{}!{}.xml.gz",
                    submitter,
                    self.domain(),
                    self.date_range_begin(),
                    self.date_range_end()
                ),
                compressed_bytes,
            )
            .write_to(writer)
    }

    pub fn to_xml(&self) -> String {
        let mut xml = String::with_capacity(128);
        let _ = writeln!(&mut xml, "<?xml version=\"1.0\" encoding=\"UTF-8\" ?>");
        let _ = writeln!(
            &mut xml,
            "<feedback xmlns=\"urn:ietf:params:xml:ns:dmarc-2.0\">"
        );
        if self.version != 0.0 {
            let _ = writeln!(&mut xml, "\t<version>{:.1}</version>", self.version);
        }
        self.report_metadata.to_xml(&mut xml);
        self.policy_published.to_xml(&mut xml);
        for record in &self.record {
            record.to_xml(&mut xml);
        }
        let _ = writeln!(&mut xml, "</feedback>");
        xml
    }
}

impl Record {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_dkim_output(mut self, dkim_output: &[DkimOutput<'_>]) -> Self {
        for dkim in dkim_output {
            if let Some(signature) = dkim.signature() {
                let (result, human_result) = match dkim.result() {
                    mail_auth::DkimResult::Pass => (DkimResult::Pass, None),
                    mail_auth::DkimResult::Neutral(err) => {
                        (DkimResult::Neutral, Some(err.to_string()))
                    }
                    mail_auth::DkimResult::Fail(err) => (DkimResult::Fail, Some(err.to_string())),
                    mail_auth::DkimResult::PermError(err) => {
                        (DkimResult::PermError, Some(err.to_string()))
                    }
                    mail_auth::DkimResult::TempError(err) => {
                        (DkimResult::TempError, Some(err.to_string()))
                    }
                    mail_auth::DkimResult::None => (DkimResult::None, None),
                };

                self.auth_results.dkim.push(DKIMAuthResult {
                    domain: signature.d.to_string(),
                    selector: signature.s.to_string(),
                    result,
                    human_result,
                });
            }
        }
        self
    }

    pub fn with_spf_output(mut self, spf_output: &SpfOutput, scope: SPFDomainScope) -> Self {
        self.auth_results.spf.push(SPFAuthResult {
            domain: spf_output.domain().to_string(),
            scope,
            result: match spf_output.result() {
                mail_auth::SpfResult::Pass => SpfResult::Pass,
                mail_auth::SpfResult::Fail => SpfResult::Fail,
                mail_auth::SpfResult::SoftFail => SpfResult::SoftFail,
                mail_auth::SpfResult::Neutral => SpfResult::Neutral,
                mail_auth::SpfResult::TempError => SpfResult::TempError,
                mail_auth::SpfResult::PermError => SpfResult::PermError,
                mail_auth::SpfResult::None => SpfResult::None,
            },
            human_result: None,
        });
        self
    }

    pub fn with_dmarc_output(mut self, dmarc_output: &DmarcOutput) -> Self {
        self.row.policy_evaluated.disposition = if *dmarc_output.dkim_result()
            == mail_auth::DmarcResult::Pass
            || *dmarc_output.spf_result() == mail_auth::DmarcResult::Pass
        {
            ActionDisposition::Pass
        } else {
            match dmarc_output.policy() {
                mail_auth::dmarc::Policy::None | mail_auth::dmarc::Policy::Unspecified => {
                    ActionDisposition::None
                }
                mail_auth::dmarc::Policy::Quarantine => ActionDisposition::Quarantine,
                mail_auth::dmarc::Policy::Reject => ActionDisposition::Reject,
            }
        };
        self.row.policy_evaluated.dkim = dmarc_output.dkim_result().into();
        self.row.policy_evaluated.spf = dmarc_output.spf_result().into();
        self
    }

    pub fn with_source_ip(mut self, source_ip: IpAddr) -> Self {
        self.row.source_ip = Some(source_ip);
        self
    }

    pub fn with_count(mut self, count: u32) -> Self {
        self.row.count = count;
        self
    }

    pub fn with_action_disposition(mut self, disposition: ActionDisposition) -> Self {
        self.row.policy_evaluated.disposition = disposition;
        self
    }

    pub fn with_dmarc_dkim_result(mut self, dkim: DmarcResult) -> Self {
        self.row.policy_evaluated.dkim = dkim;
        self
    }

    pub fn with_dmarc_spf_result(mut self, spf: DmarcResult) -> Self {
        self.row.policy_evaluated.spf = spf;
        self
    }

    pub fn with_envelope_from(mut self, envelope_from: impl Into<String>) -> Self {
        self.identifiers.envelope_from = envelope_from.into();
        self
    }

    pub fn with_header_from(mut self, header_from: impl Into<String>) -> Self {
        self.identifiers.header_from = header_from.into();
        self
    }

    pub fn with_dkim_auth_result(mut self, auth_result: DKIMAuthResult) -> Self {
        self.auth_results.dkim.push(auth_result);
        self
    }
}

impl PolicyPublished {
    pub fn from_record(domain: impl Into<String>, dmarc: &Dmarc) -> Self {
        PolicyPublished {
            domain: domain.into(),
            adkim: (&dmarc.adkim).into(),
            aspf: (&dmarc.aspf).into(),
            p: (&dmarc.p).into(),
            sp: (&dmarc.sp).into(),
            np: (&dmarc.np).into(),
            testing: dmarc.t,
            discovery_method: Discovery::Treewalk,
            fo: Some(
                match &dmarc.fo {
                    mail_auth::dmarc::Report::All => "0",
                    mail_auth::dmarc::Report::Any => "1",
                    mail_auth::dmarc::Report::Dkim => "d",
                    mail_auth::dmarc::Report::Spf => "s",
                    mail_auth::dmarc::Report::DkimSpf => "d:s",
                }
                .to_string(),
            ),
            version_published: None,
        }
    }
}

impl DKIMAuthResult {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_domain(mut self, domain: impl Into<String>) -> Self {
        self.domain = domain.into();
        self
    }

    pub fn with_selector(mut self, selector: impl Into<String>) -> Self {
        self.selector = selector.into();
        self
    }

    pub fn with_human_result(mut self, human_result: impl Into<String>) -> Self {
        self.human_result = Some(human_result.into());
        self
    }
}

impl From<&mail_auth::DmarcResult> for DmarcResult {
    fn from(result: &mail_auth::DmarcResult) -> Self {
        match result {
            mail_auth::DmarcResult::Pass => DmarcResult::Pass,
            _ => DmarcResult::Fail,
        }
    }
}

impl From<&mail_auth::dmarc::Alignment> for Alignment {
    fn from(alignment: &mail_auth::dmarc::Alignment) -> Self {
        match alignment {
            mail_auth::dmarc::Alignment::Relaxed => Alignment::Relaxed,
            mail_auth::dmarc::Alignment::Strict => Alignment::Strict,
        }
    }
}

impl From<&mail_auth::dmarc::Policy> for Disposition {
    fn from(policy: &mail_auth::dmarc::Policy) -> Self {
        match policy {
            mail_auth::dmarc::Policy::None | mail_auth::dmarc::Policy::Unspecified => {
                Disposition::None
            }
            mail_auth::dmarc::Policy::Quarantine => Disposition::Quarantine,
            mail_auth::dmarc::Policy::Reject => Disposition::Reject,
        }
    }
}

impl ReportMetadata {
    fn to_xml(&self, xml: &mut String) {
        let _ = writeln!(xml, "\t<report_metadata>");
        let _ = writeln!(
            xml,
            "\t\t<org_name>{}</org_name>",
            escape_xml(&self.org_name)
        );
        let _ = writeln!(xml, "\t\t<email>{}</email>", escape_xml(&self.email));
        if let Some(eci) = &self.extra_contact_info {
            let _ = writeln!(
                xml,
                "\t\t<extra_contact_info>{}</extra_contact_info>",
                escape_xml(eci)
            );
        }
        let _ = writeln!(
            xml,
            "\t\t<report_id>{}</report_id>",
            escape_xml(&self.report_id)
        );
        self.date_range.to_xml(xml);
        match self.error.len() {
            0 => {}
            1 => {
                let _ = writeln!(xml, "\t\t<error>{}</error>", escape_xml(&self.error[0]));
            }
            _ => {
                let _ = writeln!(
                    xml,
                    "\t\t<error>{}</error>",
                    escape_xml(&self.error.join("; "))
                );
            }
        }
        if let Some(generator) = &self.generator {
            let _ = writeln!(xml, "\t\t<generator>{}</generator>", escape_xml(generator));
        }
        let _ = writeln!(xml, "\t</report_metadata>");
    }
}

impl PolicyPublished {
    fn to_xml(&self, xml: &mut String) {
        let _ = writeln!(xml, "\t<policy_published>");
        let _ = writeln!(xml, "\t\t<domain>{}</domain>", escape_xml(&self.domain));
        let _ = writeln!(xml, "\t\t<p>{}</p>", self.p);
        if self.sp != Disposition::Unspecified {
            let _ = writeln!(xml, "\t\t<sp>{}</sp>", self.sp);
        }
        if self.np != Disposition::Unspecified {
            let _ = writeln!(xml, "\t\t<np>{}</np>", self.np);
        }
        if self.adkim != Alignment::Unspecified {
            let _ = writeln!(xml, "\t\t<adkim>{}</adkim>", self.adkim);
        }
        if self.aspf != Alignment::Unspecified {
            let _ = writeln!(xml, "\t\t<aspf>{}</aspf>", self.aspf);
        }
        if self.discovery_method != Discovery::Unspecified {
            let _ = writeln!(
                xml,
                "\t\t<discovery_method>{}</discovery_method>",
                self.discovery_method
            );
        }
        if let Some(fo) = &self.fo {
            let _ = writeln!(xml, "\t\t<fo>{}</fo>", escape_xml(fo));
        }
        let _ = writeln!(
            xml,
            "\t\t<testing>{}</testing>",
            if self.testing { "y" } else { "n" }
        );
        let _ = writeln!(xml, "\t</policy_published>");
    }
}

impl DateRange {
    fn to_xml(&self, xml: &mut String) {
        let _ = writeln!(xml, "\t\t<date_range>");
        let _ = writeln!(xml, "\t\t\t<begin>{}</begin>", self.begin);
        let _ = writeln!(xml, "\t\t\t<end>{}</end>", self.end);
        let _ = writeln!(xml, "\t\t</date_range>");
    }
}

impl Record {
    fn to_xml(&self, xml: &mut String) {
        let _ = writeln!(xml, "\t<record>");
        self.row.to_xml(xml);
        self.identifiers.to_xml(xml);
        self.auth_results.to_xml(xml);
        let _ = writeln!(xml, "\t</record>");
    }
}

impl Row {
    fn to_xml(&self, xml: &mut String) {
        let _ = writeln!(xml, "\t\t<row>");
        if let Some(source_ip) = &self.source_ip {
            let _ = writeln!(xml, "\t\t\t<source_ip>{source_ip}</source_ip>");
        }
        let _ = writeln!(xml, "\t\t\t<count>{}</count>", self.count);
        self.policy_evaluated.to_xml(xml);
        let _ = writeln!(xml, "\t\t</row>");
    }
}

impl PolicyEvaluated {
    fn to_xml(&self, xml: &mut String) {
        let _ = writeln!(xml, "\t\t\t<policy_evaluated>");
        let _ = writeln!(
            xml,
            "\t\t\t\t<disposition>{}</disposition>",
            self.disposition
        );
        let _ = writeln!(xml, "\t\t\t\t<dkim>{}</dkim>", self.dkim);
        let _ = writeln!(xml, "\t\t\t\t<spf>{}</spf>", self.spf);
        for reason in &self.reason {
            reason.to_xml(xml);
        }
        let _ = writeln!(xml, "\t\t\t</policy_evaluated>");
    }
}

impl PolicyOverrideReason {
    fn to_xml(&self, xml: &mut String) {
        let _ = writeln!(xml, "\t\t\t\t<reason>");
        let _ = writeln!(xml, "\t\t\t\t\t<type>{}</type>", self.type_);
        if let Some(comment) = &self.comment {
            let _ = writeln!(xml, "\t\t\t\t\t<comment>{}</comment>", escape_xml(comment));
        }
        let _ = writeln!(xml, "\t\t\t\t</reason>");
    }
}

impl Identifier {
    fn to_xml(&self, xml: &mut String) {
        let _ = writeln!(xml, "\t\t<identifiers>");
        if let Some(envelope_to) = &self.envelope_to {
            let _ = writeln!(
                xml,
                "\t\t\t<envelope_to>{}</envelope_to>",
                escape_xml(envelope_to)
            );
        }
        let _ = writeln!(
            xml,
            "\t\t\t<envelope_from>{}</envelope_from>",
            escape_xml(&self.envelope_from)
        );
        let _ = writeln!(
            xml,
            "\t\t\t<header_from>{}</header_from>",
            escape_xml(&self.header_from)
        );
        let _ = writeln!(xml, "\t\t</identifiers>");
    }
}

impl AuthResult {
    fn to_xml(&self, xml: &mut String) {
        let _ = writeln!(xml, "\t\t<auth_results>");
        for dkim in &self.dkim {
            dkim.to_xml(xml);
        }
        if let Some(spf) = self
            .spf
            .iter()
            .find(|spf| spf.scope != SPFDomainScope::Helo)
        {
            spf.to_xml(xml);
        }
        let _ = writeln!(xml, "\t\t</auth_results>");
    }
}

impl DKIMAuthResult {
    fn to_xml(&self, xml: &mut String) {
        let _ = writeln!(xml, "\t\t\t<dkim>");
        let _ = writeln!(xml, "\t\t\t\t<domain>{}</domain>", escape_xml(&self.domain));
        let _ = writeln!(
            xml,
            "\t\t\t\t<selector>{}</selector>",
            escape_xml(&self.selector)
        );
        let _ = writeln!(xml, "\t\t\t\t<result>{}</result>", self.result);
        if let Some(result) = &self.human_result {
            let _ = writeln!(
                xml,
                "\t\t\t\t<human_result>{}</human_result>",
                escape_xml(result)
            );
        }
        let _ = writeln!(xml, "\t\t\t</dkim>");
    }
}

impl SPFAuthResult {
    fn to_xml(&self, xml: &mut String) {
        let _ = writeln!(xml, "\t\t\t<spf>");
        let _ = writeln!(xml, "\t\t\t\t<domain>{}</domain>", escape_xml(&self.domain));
        if self.scope == SPFDomainScope::MailFrom {
            let _ = writeln!(xml, "\t\t\t\t<scope>{}</scope>", self.scope);
        }
        let _ = writeln!(xml, "\t\t\t\t<result>{}</result>", self.result);
        if let Some(result) = &self.human_result {
            let _ = writeln!(
                xml,
                "\t\t\t\t<human_result>{}</human_result>",
                escape_xml(result)
            );
        }
        let _ = writeln!(xml, "\t\t\t</spf>");
    }
}

impl Display for Alignment {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Alignment::Strict => "s",
            Alignment::Relaxed | Alignment::Unspecified => "r",
        })
    }
}

impl Display for Disposition {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Disposition::None | Disposition::Unspecified => "none",
            Disposition::Quarantine => "quarantine",
            Disposition::Reject => "reject",
        })
    }
}

impl Display for ActionDisposition {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            ActionDisposition::None | ActionDisposition::Unspecified => "none",
            ActionDisposition::Pass => "pass",
            ActionDisposition::Quarantine => "quarantine",
            ActionDisposition::Reject => "reject",
        })
    }
}

impl Display for DmarcResult {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            DmarcResult::Pass => "pass",
            DmarcResult::Fail => "fail",
            DmarcResult::Unspecified => "",
        })
    }
}

impl Display for PolicyOverride {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            PolicyOverride::TrustedForwarder => "trusted_forwarder",
            PolicyOverride::MailingList => "mailing_list",
            PolicyOverride::LocalPolicy => "local_policy",
            PolicyOverride::PolicyTestMode => "policy_test_mode",
            PolicyOverride::Other => "other",
        })
    }
}

impl Display for Discovery {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Discovery::Psl => "psl",
            Discovery::Treewalk => "treewalk",
            Discovery::Unspecified => "",
        })
    }
}

impl Display for DkimResult {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            DkimResult::None => "none",
            DkimResult::Pass => "pass",
            DkimResult::Fail => "fail",
            DkimResult::Policy => "policy",
            DkimResult::Neutral => "neutral",
            DkimResult::TempError => "temperror",
            DkimResult::PermError => "permerror",
        })
    }
}

impl Display for SPFDomainScope {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            SPFDomainScope::Helo => "helo",
            SPFDomainScope::MailFrom | SPFDomainScope::Unspecified => "mfrom",
        })
    }
}

impl Display for SpfResult {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            SpfResult::None => "none",
            SpfResult::Neutral => "neutral",
            SpfResult::Pass => "pass",
            SpfResult::Fail => "fail",
            SpfResult::SoftFail => "softfail",
            SpfResult::TempError => "temperror",
            SpfResult::PermError => "permerror",
        })
    }
}

fn escape_xml(text: &str) -> Cow<'_, str> {
    if !text.as_bytes().iter().any(|ch| b"\"'<>&".contains(ch)) {
        return Cow::Borrowed(text);
    }
    let mut escaped = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&apos;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '&' => escaped.push_str("&amp;"),
            _ => escaped.push(ch),
        }
    }
    Cow::Owned(escaped)
}
