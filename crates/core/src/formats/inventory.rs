//! CSV asset inventories.

use super::model::Survey;
use super::Format;
use crate::CoreError;

/// `Ok` when `text` is a device table. `Err(Some(reason))` when it is a
/// table but not one that can be read as devices, with a sentence for the
/// user; `Err(None)` when it is not a table at all.
pub fn looks_like(_text: &str) -> Result<(), Option<String>> {
    Err(None)
}

pub fn read(_text: &str) -> Result<Survey, CoreError> {
    Ok(Survey::new(Format::Inventory))
}
