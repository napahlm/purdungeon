//! Preference commands: read them when the window starts, write them when
//! one changes. They have nothing to do with the open project, and work the
//! same on the start screen.

use purdungeon_core::CoreError;
use tauri::State;

use crate::preferences::{Preferences, PreferencesFile};

/// The preferences as last saved, or the defaults.
#[tauri::command]
pub async fn get_preferences(file: State<'_, PreferencesFile>) -> Result<Preferences, CoreError> {
    Ok(file.read())
}

/// Keep `preferences` for next time.
#[tauri::command]
pub async fn set_preferences(
    preferences: Preferences,
    file: State<'_, PreferencesFile>,
) -> Result<(), CoreError> {
    file.write(&preferences)
}
