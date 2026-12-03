//! Nessus's CSV export.

use super::model::Survey;
use super::Format;
use crate::CoreError;

pub fn looks_like(_text: &str) -> bool {
    false
}

pub fn read(_text: &str) -> Result<Survey, CoreError> {
    Ok(Survey::new(Format::NessusCsv))
}
