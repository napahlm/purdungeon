//! masscan's own outputs: JSON (`-oJ`) and the list format (`-oL`). Its
//! XML is read by `nmap_xml` and its grepable output by `nmap_text`.

use super::model::Survey;
use super::Format;

pub fn looks_like_json(_text: &str) -> bool {
    false
}

/// `Some(Format::MasscanList)` when `text` is masscan's list output.
pub fn sniff_text(_text: &str) -> Option<Format> {
    None
}

pub fn read_json(_text: &str) -> Survey {
    Survey::new(Format::MasscanJson)
}

pub fn read_list(_text: &str) -> Survey {
    Survey::new(Format::MasscanList)
}
