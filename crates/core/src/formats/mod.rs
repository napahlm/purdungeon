//! Every kind of file purdungeon reads: the registry of formats, the
//! detector that tells them apart by content, and the readers that turn the
//! ones that are not packet captures into a [`Survey`].
//!
//! Adding a format is three steps: a [`Format`] variant with its row in
//! [`REGISTRY`], a rule in [`sniff`], and a reader behind [`read`]. Nothing
//! else in the core or the app names formats.
//!
//! A reader gives back the devices a file describes as a [`Survey`]. What a
//! vulnerability scan found on them is too much to give back whole, and is
//! handed to a [`FindingSink`] while the file is read (see [`findings`]).

pub mod findings;
mod inputs;
mod inventory;
mod masscan;
pub mod model;
mod neighbors;
mod nessus;
mod nessus_csv;
mod nmap_scripts;
mod nmap_text;
mod nmap_xml;
pub(crate) mod text;
mod xml;

use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::Serialize;

pub use findings::{Finding, FindingKind, FindingSink, Plugin};
pub use inputs::{inspect, InputFile, Inputs, PROJECT};
pub use model::{Claim, Device, Hop, Run, Script, Service, SkippedRecords, Survey, Transport};

use crate::CoreError;

/// How a source's facts are weighed, and what it may add to the session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum SourceKind {
    /// Packets read from a file: the only kind, with `Live`, that proves
    /// two devices talked.
    Capture,
    /// Packets read from an interface.
    Live,
    /// An active scan: devices, open ports, routes. Never conversations.
    Scan,
    /// A neighbour table copied off a device: address to MAC, first hand.
    Table,
    /// Someone's own list of what is on the network.
    Inventory,
}

impl SourceKind {
    #[must_use]
    pub fn id(self) -> &'static str {
        match self {
            Self::Capture => "capture",
            Self::Live => "live",
            Self::Scan => "scan",
            Self::Table => "table",
            Self::Inventory => "inventory",
        }
    }

    /// Whether the source watched traffic, as opposed to asking or being told.
    #[must_use]
    pub fn observes_traffic(self) -> bool {
        matches!(self, Self::Capture | Self::Live)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Format {
    Pcap,
    PcapNg,
    NmapXml,
    NmapNormal,
    NmapGrepable,
    MasscanXml,
    MasscanJson,
    MasscanList,
    MasscanGrepable,
    Nessus,
    NessusCsv,
    NeighborTable,
    Inventory,
}

/// One row of the registry: everything the rest of the program needs to
/// know about a format without matching on it.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct FormatInfo {
    pub format: Format,
    /// Stable identifier, stored in `sources.format`.
    pub id: &'static str,
    /// What to call it in the UI.
    pub label: &'static str,
    /// The tool that writes it, stored with every fact it contributes.
    pub tool: &'static str,
    pub kind: SourceKind,
    /// File extensions it usually arrives with, for the file picker. The
    /// detector reads content and does not depend on them.
    pub extensions: &'static [&'static str],
    /// Among output files of the same tool run, the one with the highest
    /// rank is kept and the others are recognised as duplicates.
    pub richness: u8,
}

pub const REGISTRY: &[FormatInfo] = &[
    FormatInfo {
        format: Format::Pcap,
        id: "pcap",
        label: "pcap capture",
        tool: "capture",
        kind: SourceKind::Capture,
        extensions: &["pcap", "cap"],
        richness: 0,
    },
    FormatInfo {
        format: Format::PcapNg,
        id: "pcapng",
        label: "pcapng capture",
        tool: "capture",
        kind: SourceKind::Capture,
        extensions: &["pcapng"],
        richness: 0,
    },
    FormatInfo {
        format: Format::NmapXml,
        id: "nmap-xml",
        label: "nmap XML",
        tool: "nmap",
        kind: SourceKind::Scan,
        extensions: &["xml"],
        richness: 3,
    },
    FormatInfo {
        format: Format::NmapNormal,
        id: "nmap-normal",
        label: "nmap output",
        tool: "nmap",
        kind: SourceKind::Scan,
        extensions: &["nmap", "txt"],
        richness: 2,
    },
    FormatInfo {
        format: Format::NmapGrepable,
        id: "nmap-grepable",
        label: "nmap grepable",
        tool: "nmap",
        kind: SourceKind::Scan,
        extensions: &["gnmap"],
        richness: 1,
    },
    FormatInfo {
        format: Format::MasscanXml,
        id: "masscan-xml",
        label: "masscan XML",
        tool: "masscan",
        kind: SourceKind::Scan,
        extensions: &["xml"],
        richness: 3,
    },
    FormatInfo {
        format: Format::MasscanJson,
        id: "masscan-json",
        label: "masscan JSON",
        tool: "masscan",
        kind: SourceKind::Scan,
        extensions: &["json"],
        richness: 3,
    },
    FormatInfo {
        format: Format::MasscanList,
        id: "masscan-list",
        label: "masscan list",
        tool: "masscan",
        kind: SourceKind::Scan,
        extensions: &["txt", "list"],
        richness: 2,
    },
    FormatInfo {
        format: Format::MasscanGrepable,
        id: "masscan-grepable",
        label: "masscan grepable",
        tool: "masscan",
        kind: SourceKind::Scan,
        extensions: &["gnmap", "txt"],
        richness: 1,
    },
    FormatInfo {
        format: Format::Nessus,
        id: "nessus",
        label: "Nessus report",
        tool: "nessus",
        kind: SourceKind::Scan,
        extensions: &["nessus"],
        richness: 3,
    },
    FormatInfo {
        format: Format::NessusCsv,
        id: "nessus-csv",
        label: "Nessus CSV",
        tool: "nessus",
        kind: SourceKind::Scan,
        extensions: &["csv"],
        richness: 1,
    },
    FormatInfo {
        format: Format::NeighborTable,
        id: "neighbor-table",
        label: "ARP / neighbour table",
        tool: "arp",
        kind: SourceKind::Table,
        extensions: &["txt", "log"],
        richness: 0,
    },
    FormatInfo {
        format: Format::Inventory,
        id: "inventory",
        label: "asset inventory",
        tool: "inventory",
        kind: SourceKind::Inventory,
        extensions: &["csv", "tsv"],
        richness: 0,
    },
];

impl Format {
    #[must_use]
    pub fn info(self) -> &'static FormatInfo {
        REGISTRY
            .iter()
            .find(|info| info.format == self)
            .expect("every format has a registry row")
    }

    #[must_use]
    pub fn id(self) -> &'static str {
        self.info().id
    }

    #[must_use]
    pub fn label(self) -> &'static str {
        self.info().label
    }

    #[must_use]
    pub fn tool(self) -> &'static str {
        self.info().tool
    }

    #[must_use]
    pub fn kind(self) -> SourceKind {
        self.info().kind
    }

    #[must_use]
    pub fn from_id(id: &str) -> Option<Self> {
        REGISTRY
            .iter()
            .find(|info| info.id == id)
            .map(|info| info.format)
    }
}

/// Every extension a readable file usually carries, sorted, for the file
/// picker. Detection never depends on it.
#[must_use]
pub fn known_extensions() -> Vec<&'static str> {
    let mut all: Vec<&str> = REGISTRY
        .iter()
        .flat_map(|info| info.extensions.iter().copied())
        .collect();
    all.sort_unstable();
    all.dedup();
    all
}

/// What purdungeon reads, as one phrase for messages about a file it does
/// not.
pub const READS: &str = "pcap and pcapng captures, nmap output (-oX, -oN, -oG), Nessus reports \
    (.nessus or CSV), masscan output, ARP and neighbour tables (arp -a, ip neigh, show ip arp) \
    and CSV asset inventories";

/// How much of a file the detector looks at. Enough for an XML prologue with
/// a long comment (nmap quotes its whole command line there) and a few dozen
/// rows of a table.
const SNIFF_BYTES: usize = 64 * 1024;

/// Work out what a file is from its content. The extension only breaks a
/// tie the content leaves open (an nmap text file with no hosts in it).
pub fn detect(path: &Path) -> Result<Format, CoreError> {
    let mut head = Vec::with_capacity(SNIFF_BYTES);
    File::open(path)?
        .take(SNIFF_BYTES as u64)
        .read_to_end(&mut head)?;
    let extension = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    sniff(&head, extension.as_deref()).map_err(CoreError::Unrecognized)
}

/// `what` is a sentence saying what the file looks like.
fn unrecognised(what: &str) -> String {
    format!("{what} purdungeon reads {READS}.")
}

/// The first element name in an XML document, skipping the prologue,
/// comments and the doctype, with the text of its start tag.
fn xml_root(text: &str) -> Option<(&str, &str)> {
    let mut rest = text;
    loop {
        let start = rest.find('<')?;
        rest = &rest[start..];
        if let Some(after) = rest.strip_prefix("<!--") {
            rest = &after[after.find("-->")? + 3..];
        } else if rest.starts_with("<?") || rest.starts_with("<!") {
            rest = &rest[rest.find('>')? + 1..];
        } else {
            let tag_end = rest.find('>').unwrap_or(rest.len());
            let tag = &rest[1..tag_end];
            let name_end = tag
                .find(|c: char| c.is_whitespace() || c == '/')
                .unwrap_or(tag.len());
            return Some((&tag[..name_end], tag));
        }
    }
}

fn sniff_xml(text: &str) -> Result<Format, String> {
    match xml_root(text) {
        Some(("nmaprun", tag)) if tag.contains("scanner=\"masscan\"") => Ok(Format::MasscanXml),
        Some(("nmaprun", _)) => Ok(Format::NmapXml),
        Some(("NessusClientData_v2", _)) => Ok(Format::Nessus),
        Some(("NessusClientData", _)) => Err(
            "This is a Nessus version 1 report. Export the scan again as \".nessus\" \
             (version 2) and drop that."
                .to_string(),
        ),
        Some((root, _)) => Err(unrecognised(&format!(
            "This is an XML file, but not a scan result (its root element is <{root}>)."
        ))),
        None => Err(unrecognised(
            "This looks like XML, but it has no root element.",
        )),
    }
}

fn sniff_binary(head: &[u8]) -> Option<Result<Format, String>> {
    let magic = head.get(..4)?;
    match u32::from_le_bytes([magic[0], magic[1], magic[2], magic[3]]) {
        0xA1B2_C3D4 | 0xD4C3_B2A1 | 0xA1B2_3C4D | 0x4D3C_B2A1 => return Some(Ok(Format::Pcap)),
        0x0A0D_0D0A => return Some(Ok(Format::PcapNg)),
        _ => {}
    }
    let packed = if magic.starts_with(&[0x1f, 0x8b]) {
        Some("a gzip archive")
    } else if magic.starts_with(b"PK\x03\x04") {
        Some("a zip archive")
    } else if magic.starts_with(&[0xfd, b'7', b'z', b'X']) || magic.starts_with(b"7z\xbc\xaf") {
        Some("a compressed archive")
    } else {
        None
    };
    if let Some(kind) = packed {
        return Some(Err(format!(
            "This is {kind}. Unpack it and drop the files inside."
        )));
    }
    if crate::project::is_project(head) {
        return Some(Err(
            "This is a purdungeon project. Open it on its own: a project cannot be added to \
             another one."
                .to_string(),
        ));
    }
    let probe = &head[..head.len().min(1024)];
    if !text::is_utf16(head) && probe.contains(&0) {
        return Some(Err(unrecognised(
            "This is a binary file, but not a packet capture.",
        )));
    }
    None
}

/// Work out what the first bytes of a file are. `Err` carries a sentence
/// for the user saying what the file looks like and what would be read.
pub fn sniff(head: &[u8], extension: Option<&str>) -> Result<Format, String> {
    if head.iter().all(u8::is_ascii_whitespace) {
        return Err("This file is empty.".to_string());
    }
    if let Some(result) = sniff_binary(head) {
        return result;
    }
    let decoded = text::decode(head);
    let text = decoded.trim_start();
    if text.starts_with('<') {
        return sniff_xml(text);
    }
    if text.starts_with('[') || text.starts_with('{') {
        return if masscan::looks_like_json(text) {
            Ok(Format::MasscanJson)
        } else {
            Err(unrecognised("This is a JSON file, but not masscan output."))
        };
    }
    if let Some(format) = nmap_text::sniff(text, extension) {
        return Ok(format);
    }
    if let Some(format) = masscan::sniff_text(text) {
        return Ok(format);
    }
    if nessus_csv::looks_like(text) {
        return Ok(Format::NessusCsv);
    }
    if neighbors::looks_like(text) {
        return Ok(Format::NeighborTable);
    }
    match inventory::looks_like(text) {
        Ok(()) => Ok(Format::Inventory),
        Err(Some(reason)) => Err(reason),
        Err(None) => Err(unrecognised(
            "This is a text file, but nothing in it looks like scan output or a device table.",
        )),
    }
}

/// What a reader needs besides the bytes.
pub struct ReadContext<'a> {
    /// Advanced by bytes consumed, for the progress bar.
    pub progress: &'a AtomicU64,
    /// When the file was last written (epoch seconds): the time to give
    /// facts from a format that carries none of its own.
    pub file_time: f64,
}

fn read_text(path: &Path, ctx: &ReadContext<'_>) -> Result<String, CoreError> {
    let bytes = std::fs::read(path)?;
    ctx.progress.store(bytes.len() as u64, Ordering::Relaxed);
    Ok(text::decode(&bytes).into_owned())
}

/// Read a non-capture file into a survey. Captures go to the packet reader
/// (`ingest::pcap`) instead. The findings of a file that has them (a
/// vulnerability scan) do not come back in the survey: they are handed to
/// `sink` as they are read.
pub(crate) fn read(
    format: Format,
    path: &Path,
    ctx: &ReadContext<'_>,
    sink: &mut dyn FindingSink,
) -> Result<Survey, CoreError> {
    let open = || File::open(path).map(BufReader::new);
    match format {
        Format::Pcap | Format::PcapNg => Err(CoreError::Internal(
            "captures are read by the packet reader".into(),
        )),
        Format::NmapXml | Format::MasscanXml => nmap_xml::read(open()?, format, ctx.progress),
        Format::NmapNormal => Ok(nmap_text::read_normal(&read_text(path, ctx)?)),
        Format::NmapGrepable | Format::MasscanGrepable => {
            Ok(nmap_text::read_grepable(&read_text(path, ctx)?, format))
        }
        Format::MasscanJson => Ok(masscan::read_json(&read_text(path, ctx)?)),
        Format::MasscanList => Ok(masscan::read_list(&read_text(path, ctx)?)),
        Format::Nessus => nessus::read(open()?, ctx.progress, sink),
        Format::NessusCsv => nessus_csv::read(&read_text(path, ctx)?, sink),
        Format::NeighborTable => Ok(neighbors::read(&read_text(path, ctx)?)),
        Format::Inventory => inventory::read(&read_text(path, ctx)?),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_covers_every_format_once() {
        for info in REGISTRY {
            assert_eq!(info.format.id(), info.id);
            assert_eq!(Format::from_id(info.id), Some(info.format));
        }
        let mut ids: Vec<&str> = REGISTRY.iter().map(|i| i.id).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), REGISTRY.len(), "format ids must be unique");
    }

    #[test]
    fn captures_by_magic() {
        assert_eq!(
            sniff(&[0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0], None),
            Ok(Format::Pcap)
        );
        assert_eq!(
            sniff(&[0x4d, 0x3c, 0xb2, 0xa1, 2, 0, 4, 0], None),
            Ok(Format::Pcap)
        );
        assert_eq!(
            sniff(&[0x0a, 0x0d, 0x0d, 0x0a, 0, 0, 0, 0], None),
            Ok(Format::PcapNg)
        );
    }

    #[test]
    fn xml_by_root_element_not_extension() {
        let nmap = br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<?xml-stylesheet href="file:///usr/share/nmap/nmap.xsl" type="text/xsl"?>
<!-- Nmap 7.94 scan initiated Mon Nov  2 10:00:00 2026 as: nmap -oX - <target> -->
<nmaprun scanner="nmap" args="nmap -oX - 10.0.0.0/24" start="1" version="7.94">"#;
        assert_eq!(sniff(nmap, Some("txt")), Ok(Format::NmapXml));
        let masscan = br#"<?xml version="1.0"?>
<nmaprun scanner="masscan" start="1" version="1.0-BETA" xmloutputversion="1.03">"#;
        assert_eq!(sniff(masscan, None), Ok(Format::MasscanXml));
        let nessus = b"<?xml version=\"1.0\" ?>\n<NessusClientData_v2>\n<Policy>";
        assert_eq!(sniff(nessus, Some("xml")), Ok(Format::Nessus));
    }

    #[test]
    fn files_it_cannot_read_say_what_they_are() {
        let html = sniff(b"<html><body>hello</body></html>", Some("xml")).unwrap_err();
        assert!(html.contains("root element is <html>"), "{html}");
        let gzip = sniff(&[0x1f, 0x8b, 8, 0, 0, 0, 0, 0], Some("pcap")).unwrap_err();
        assert!(gzip.contains("gzip archive"), "{gzip}");
        let binary = sniff(&[0x7f, b'E', b'L', b'F', 0, 0, 0, 0], None).unwrap_err();
        assert!(binary.contains("binary file"), "{binary}");
        let empty = sniff(b"  \n", None).unwrap_err();
        assert!(empty.contains("empty"), "{empty}");
        let prose = sniff(b"Meeting notes\nBring the laptop.\n", Some("txt")).unwrap_err();
        assert!(prose.contains("purdungeon reads"), "{prose}");
        let v1 = sniff(b"<?xml version=\"1.0\"?><NessusClientData>", None).unwrap_err();
        assert!(v1.contains("version 1"), "{v1}");
    }
}
