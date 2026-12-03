//! Nessus reports (`.nessus`, `NessusClientData_v2`).

use std::io::Read;
use std::sync::atomic::AtomicU64;

use super::model::Survey;
use super::Format;
use crate::CoreError;

pub fn read<R: Read>(_source: R, _progress: &AtomicU64) -> Result<Survey, CoreError> {
    Ok(Survey::new(Format::Nessus))
}
