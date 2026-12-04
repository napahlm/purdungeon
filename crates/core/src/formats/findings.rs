//! Findings: what a vulnerability scan says is wrong with a device, as a
//! reader hands it on.
//!
//! A report holds one finding for every plugin on every host, each
//! repeating the plugin's whole text. So the model is in two parts: a
//! [`Plugin`] is what a check is and says wherever it fires, kept once per
//! file, and a [`Finding`] is one firing on one device with what was
//! printed there. And a reader keeps neither: it hands them to a
//! [`FindingSink`] as it reads, so its memory does not grow with the
//! report.

use std::collections::HashMap;
use std::hash::{Hash, Hasher};

use serde::{Deserialize, Serialize};

use super::model::clip;
use crate::CoreError;

/// What kind of check a plugin is.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FindingKind {
    /// A plugin that looks for a weakness, or reports what it learned.
    #[default]
    Vulnerability,
    /// One check of a compliance audit: a setting compared with a policy.
    Compliance,
}

impl FindingKind {
    #[must_use]
    pub fn id(self) -> &'static str {
        match self {
            Self::Vulnerability => "vulnerability",
            Self::Compliance => "compliance",
        }
    }
}

/// Severity as Nessus numbers it.
pub mod severity {
    pub const INFO: u8 = 0;
    pub const LOW: u8 = 1;
    pub const MEDIUM: u8 = 2;
    pub const HIGH: u8 = 3;
    pub const CRITICAL: u8 = 4;

    /// The number for a risk as Nessus spells it (`Critical`, `None`).
    #[must_use]
    pub fn from_risk(risk: &str) -> Option<u8> {
        match risk.trim().to_ascii_lowercase().as_str() {
            "none" | "info" | "informational" => Some(INFO),
            "low" => Some(LOW),
            "medium" => Some(MEDIUM),
            "high" => Some(HIGH),
            "critical" => Some(CRITICAL),
            _ => None,
        }
    }
}

#[allow(clippy::trivially_copy_pass_by_ref)] // the signature serde asks for
fn is_false(value: &bool) -> bool {
    !*value
}

/// What a scanner's check is and says, the same on every device it fired
/// on: its name, its texts, its scores and its references.
///
/// Scores and dates are kept as the scanner wrote them. Every field is
/// plain text, a list or a flag, so that two descriptions of a plugin can
/// be compared whole: the derived `Hash` and `Eq` cover every field, which
/// is what [`PluginIndex`] tells plugins apart by.
#[derive(Debug, Default, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(default)]
pub struct Plugin {
    /// The scanner's number for the check (a Nessus plugin id).
    pub plugin_id: u32,
    pub kind: FindingKind,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub family: Option<String>,
    /// `Critical`, `High`, `Medium`, `Low` or `None`, as the plugin rates
    /// itself. A finding's own severity may differ: a scan can recast it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub risk_factor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub synopsis: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub solution: Option<String>,
    /// Links to read more, one each.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub see_also: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub cves: Vec<String>,
    /// Bugtraq ids.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub bids: Vec<String>,
    /// Other references, as `SOURCE:id` (`CWE:79`, `IAVA:2024-A-0001`).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub xrefs: Vec<String>,
    /// The products the check is about, as CPE names.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub cpes: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cvss3_base_score: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cvss3_vector: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cvss3_temporal_score: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cvss3_temporal_vector: Option<String>,
    /// CVSS version 2, which older plugins have instead of version 3.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cvss_base_score: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cvss_vector: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cvss_temporal_score: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cvss_temporal_vector: Option<String>,
    /// Tenable's own rating of how urgent the weakness is, 0 to 10.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vpr_score: Option<String>,
    /// Whether an exploit is known to exist; `None` when the plugin does
    /// not say.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exploit_available: Option<bool>,
    /// How hard exploiting it is, in the scanner's words.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exploitability_ease: Option<String>,
    /// The exploit frameworks that carry one (`Metasploit`, `CANVAS`,
    /// `Core Impact`).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub exploit_frameworks: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metasploit_name: Option<String>,
    #[serde(skip_serializing_if = "is_false")]
    pub exploited_by_malware: bool,
    /// The date CISA listed it as exploited in the wild, when it has.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub known_exploited: Option<String>,
    /// The software is no longer maintained by whoever made it.
    #[serde(skip_serializing_if = "is_false")]
    pub unsupported_by_vendor: bool,
    #[serde(skip_serializing_if = "is_false")]
    pub in_the_news: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub has_patch: Option<bool>,
    /// `remote`, `local`, `combined`, `summary`, ...
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plugin_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plugin_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plugin_publication_date: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plugin_modification_date: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub patch_publication_date: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vuln_publication_date: Option<String>,
    /// For a compliance check: the check's own id and the audit file it is
    /// from. The check's name is `name`, what it is about `description`,
    /// how to put it right `solution`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub check_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audit_file: Option<String>,
    /// What the policy asks the setting to be.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_value: Option<String>,
}

impl Plugin {
    /// The CVSS base score to list the plugin by: version 3 where the
    /// plugin has both.
    #[must_use]
    pub fn cvss(&self) -> Option<f64> {
        [&self.cvss3_base_score, &self.cvss_base_score]
            .into_iter()
            .flatten()
            .find_map(|score| score.trim().parse::<f64>().ok())
            .filter(|score| score.is_finite())
    }

    /// Whether an exploit is known: the plugin says so outright, names a
    /// framework that carries one, or the weakness is on record as used.
    #[must_use]
    pub fn exploitable(&self) -> bool {
        self.exploit_available == Some(true)
            || !self.exploit_frameworks.is_empty()
            || self.exploited_by_malware
            || self.known_exploited.is_some()
    }
}

/// One time a plugin fired on one device: where, how severe, and what it
/// printed there.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Finding {
    /// Which of the file's plugins fired, counted from 0 in the order the
    /// reader handed them to the sink.
    pub plugin: usize,
    /// The port it was found on; 0 for the device as a whole.
    pub port: u16,
    /// `tcp`, `udp`, `icmp`, as the scanner wrote it.
    pub protocol: Option<String>,
    /// The scanner's name for the service on that port.
    pub service: Option<String>,
    /// 0 informational to 4 critical (see [`severity`]).
    pub severity: u8,
    /// What the plugin printed for this device, cut at
    /// [`OUTPUT_CAP`](super::model::OUTPUT_CAP).
    pub output: Option<String>,
    /// How long the output was before it was cut.
    pub output_bytes: usize,
    /// For a compliance check: `PASSED`, `FAILED`, `WARNING` or `ERROR`.
    pub result: Option<String>,
    /// For a compliance check: what the setting was found to be.
    pub actual_value: Option<String>,
    /// When the finding was first and last seen on the device, and whether
    /// it is new or back, where the scanner keeps track.
    pub first_found: Option<String>,
    pub last_found: Option<String>,
    pub state: Option<String>,
}

/// Where a reader puts the findings of a file as it reads them.
pub trait FindingSink {
    /// A plugin the file has not described before. Plugins are numbered
    /// from 0 in the order they arrive here, and a plugin arrives before
    /// any finding that names it.
    fn plugin(&mut self, plugin: &Plugin) -> Result<(), CoreError>;

    /// A plugin fired on the host of the reader's record `record` (see
    /// [`Survey::records`](super::model::Survey::records)).
    fn finding(&mut self, record: usize, finding: &Finding) -> Result<(), CoreError>;
}

/// A sink that keeps what it is given, for files small enough to hold: the
/// tests, and anything that wants a file's findings as a list.
#[derive(Debug, Default)]
pub struct Collected {
    pub plugins: Vec<Plugin>,
    /// `(record, finding)` in the order they were read.
    pub findings: Vec<(usize, Finding)>,
}

impl FindingSink for Collected {
    fn plugin(&mut self, plugin: &Plugin) -> Result<(), CoreError> {
        self.plugins.push(plugin.clone());
        Ok(())
    }

    fn finding(&mut self, record: usize, finding: &Finding) -> Result<(), CoreError> {
        self.findings.push((record, finding.clone()));
        Ok(())
    }
}

/// A sink for whoever wants a file's devices and not its findings.
pub struct NoFindings;

impl FindingSink for NoFindings {
    fn plugin(&mut self, _: &Plugin) -> Result<(), CoreError> {
        Ok(())
    }

    fn finding(&mut self, _: usize, _: &Finding) -> Result<(), CoreError> {
        Ok(())
    }
}

/// Tells the plugins of one file apart, so that each is handed to the sink
/// once however many hosts repeat it. Two descriptions are the same plugin
/// when every field agrees: a report stitched together from scans made a
/// year apart may describe one plugin id in two ways, and both are kept.
///
/// What it holds is a number per distinct plugin, never the texts.
#[derive(Default)]
pub struct PluginIndex {
    /// Plugin id and a hash of the whole description, to its number.
    known: HashMap<(u32, u64), usize>,
}

impl PluginIndex {
    /// The number of `plugin`, handing it to `sink` first if the file has
    /// not described it before.
    pub fn number(
        &mut self,
        plugin: &Plugin,
        sink: &mut dyn FindingSink,
    ) -> Result<usize, CoreError> {
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        plugin.hash(&mut hasher);
        let key = (plugin.plugin_id, hasher.finish());
        if let Some(number) = self.known.get(&key) {
            return Ok(*number);
        }
        let number = self.known.len();
        sink.plugin(plugin)?;
        self.known.insert(key, number);
        Ok(number)
    }

    /// How many distinct plugins the file has described so far.
    #[must_use]
    pub fn len(&self) -> usize {
        self.known.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.known.is_empty()
    }
}

/// Text collected piece by piece and kept up to a cap. What arrives beyond
/// the cap is counted and dropped, so an element of any length costs no
/// more memory than its cap.
#[derive(Debug, Default)]
pub struct Capped {
    text: String,
    bytes: usize,
    cap: usize,
    /// Leave out the line breaks the text opens with.
    lead: bool,
}

impl Capped {
    #[must_use]
    pub fn new(cap: usize) -> Self {
        Self {
            text: String::new(),
            bytes: 0,
            cap,
            lead: false,
        }
    }

    /// For something a tool printed: scanners open an output with an empty
    /// line or two, which are no part of it and must not count against the
    /// cap.
    #[must_use]
    pub fn printed(cap: usize) -> Self {
        Self {
            lead: true,
            ..Self::new(cap)
        }
    }

    pub fn push(&mut self, piece: &str) {
        let piece = if self.lead && self.bytes == 0 {
            piece.trim_start_matches(['\n', '\r'])
        } else {
            piece
        };
        self.bytes += piece.len();
        let room = self.cap.saturating_sub(self.text.len());
        if room > 0 {
            self.text.push_str(clip(piece, room));
        }
    }

    /// Whether more arrived than was kept.
    #[must_use]
    pub fn cut(&self) -> bool {
        self.bytes > self.text.len()
    }

    /// What was kept.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }

    /// How long the text was in full.
    #[must_use]
    pub fn bytes(&self) -> usize {
        self.bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_plugin_is_handed_over_once_however_often_it_is_met() {
        let mut index = PluginIndex::default();
        let mut sink = Collected::default();
        let first = Plugin {
            plugin_id: 7,
            name: "Seven".into(),
            description: Some("As first described.".into()),
            ..Plugin::default()
        };
        // The same id described differently is another plugin.
        let later = Plugin {
            description: Some("As described a year on.".into()),
            ..first.clone()
        };
        let numbers: Vec<usize> = [&first, &later, &first, &later]
            .into_iter()
            .map(|plugin| index.number(plugin, &mut sink).unwrap())
            .collect();
        assert_eq!(numbers, [0, 1, 0, 1]);
        assert_eq!(sink.plugins, [first, later]);
        assert_eq!(index.len(), 2);
    }

    #[test]
    fn version_3_of_the_score_is_preferred() {
        let mut plugin = Plugin {
            cvss_base_score: Some("7.5".into()),
            ..Plugin::default()
        };
        assert_eq!(plugin.cvss(), Some(7.5));
        plugin.cvss3_base_score = Some(" 9.8 ".into());
        assert_eq!(plugin.cvss(), Some(9.8));
        plugin.cvss3_base_score = Some("n/a".into());
        assert_eq!(plugin.cvss(), Some(7.5));
        assert!(!plugin.exploitable());
        plugin.exploit_frameworks.push("Metasploit".into());
        assert!(plugin.exploitable());
    }

    #[test]
    fn capped_text_counts_what_it_drops_and_cuts_between_characters() {
        let mut text = Capped::new(5);
        text.push("señ");
        text.push("al ✓ and more");
        // "señ" is four bytes, "a" the fifth.
        assert_eq!(text.text(), "seña");
        assert_eq!(text.bytes(), "señal ✓ and more".len());
        let mut cut = Capped::new(2);
        cut.push("ñu");
        assert_eq!(cut.text(), "ñ");
    }

    #[test]
    fn risks_are_numbered_as_nessus_numbers_them() {
        assert_eq!(severity::from_risk("Critical"), Some(severity::CRITICAL));
        assert_eq!(severity::from_risk(" none "), Some(severity::INFO));
        assert_eq!(severity::from_risk("Medium"), Some(severity::MEDIUM));
        assert_eq!(severity::from_risk(""), None);
    }
}
