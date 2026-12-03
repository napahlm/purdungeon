//! nmap's text outputs: normal (`-oN`, the `.nmap` of `-oA`, or a saved
//! terminal session) and grepable (`-oG`, `.gnmap`), plus masscan's `-oG`,
//! which uses the grepable grammar.

use super::model::Survey;
use super::Format;

/// Which of the text outputs `text` is, if any.
pub fn sniff(_text: &str, _extension: Option<&str>) -> Option<Format> {
    None
}

pub fn read_normal(_text: &str) -> Survey {
    Survey::new(Format::NmapNormal)
}

pub fn read_grepable(_text: &str, format: Format) -> Survey {
    Survey::new(format)
}
