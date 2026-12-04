//! Preferences: what belongs to the person at this machine rather than to a
//! project.
//!
//! How scrolling is read on the canvas, how fast the view pans and zooms,
//! whether anything animates and how the bubble layout feels are the same
//! whichever project is open, and say nothing about a site. So they are kept
//! in the app's config folder, beside the recent list, and never in a
//! project file.
//!
//! The file is read forgivingly. Preferences are a convenience, and one that
//! cannot be read must never keep the app from starting: a file that is not
//! JSON reads as the defaults; inside one that is, a value of the wrong kind
//! (written by a newer version, or by hand) reads as its default while the
//! rest is kept; and names not known here are passed over.
//!
//! What a number may be is the window's business. It has the sliders, and
//! brings whatever it is handed back into their range.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use purdungeon_core::CoreError;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize};
use tauri::{AppHandle, Manager};

fn internal(e: impl std::fmt::Display) -> CoreError {
    CoreError::Internal(e.to_string())
}

/// How a scroll on the canvas is read.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ScrollMode {
    /// A trackpad is told from a mouse wheel event by event, by its numbers.
    #[default]
    Auto,
    /// Everything is a trackpad: two fingers pan, a pinch zooms.
    Trackpad,
    /// Everything is a mouse: the wheel zooms.
    Mouse,
}

/// Whether things animate.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Motion {
    /// Unless the system asks for less motion.
    #[default]
    System,
    /// Never.
    Calm,
}

/// How far the view moves, as a multiple of what the input says.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Speed(pub f64);

impl Default for Speed {
    fn default() -> Self {
        Self(1.0)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Preferences {
    #[serde(deserialize_with = "lenient")]
    pub scroll: ScrollMode,
    #[serde(deserialize_with = "lenient")]
    pub pan_speed: Speed,
    #[serde(deserialize_with = "lenient")]
    pub zoom_speed: Speed,
    #[serde(deserialize_with = "lenient")]
    pub motion: Motion,
    /// Whether the panel for trying out the layout's numbers is open.
    #[serde(deserialize_with = "lenient")]
    pub physics_panel: bool,
    /// The numbers of the bubble layout that differ from the ones built in,
    /// by the names the window knows them by. Only those: a number never
    /// touched follows the built-in one when a later version changes it.
    #[serde(deserialize_with = "numbers")]
    pub physics: BTreeMap<String, f64>,
}

/// Read a value, taking one of the wrong kind for an absent one.
fn lenient<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: DeserializeOwned + Default,
{
    let value = serde_json::Value::deserialize(deserializer)?;
    Ok(serde_json::from_value(value).unwrap_or_default())
}

/// Read a table of numbers by name, keeping the entries that are numbers.
fn numbers<'de, D>(deserializer: D) -> Result<BTreeMap<String, f64>, D::Error>
where
    D: Deserializer<'de>,
{
    let serde_json::Value::Object(entries) = serde_json::Value::deserialize(deserializer)? else {
        return Ok(BTreeMap::new());
    };
    Ok(entries
        .into_iter()
        .filter_map(|(name, value)| Some((name, value.as_f64()?)))
        .collect())
}

/// The file the preferences are kept in.
pub struct PreferencesFile {
    path: PathBuf,
    /// One writer at a time: two would stage their copies under one name.
    writing: Mutex<()>,
}

impl PreferencesFile {
    pub fn new(app: &AppHandle) -> Result<Self, CoreError> {
        let config_dir = app.path().app_config_dir().map_err(internal)?;
        Ok(Self::at(&config_dir))
    }

    /// The same, in a folder of the caller's choosing.
    pub fn at(config_dir: &Path) -> Self {
        Self {
            path: config_dir.join("preferences.json"),
            writing: Mutex::new(()),
        }
    }

    /// What the file says. A file that is not there, or says nothing that
    /// can be read, is the defaults.
    pub fn read(&self) -> Preferences {
        std::fs::read(&self.path)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
            // Named values only: a bare list would otherwise be read as
            // the values in the order they are declared in.
            .filter(serde_json::Value::is_object)
            .and_then(|value| serde_json::from_value(value).ok())
            .unwrap_or_default()
    }

    /// Written beside itself, put on disk and renamed into place, like a
    /// project: whatever happens half way, the file is the old one whole or
    /// the new one whole.
    pub fn write(&self, preferences: &Preferences) -> Result<(), CoreError> {
        let _guard = self.writing.lock().map_err(internal)?;
        if let Some(folder) = self.path.parent() {
            std::fs::create_dir_all(folder)?;
        }
        let staged = self.path.with_extension("json.saving");
        let written = (|| {
            let bytes = serde_json::to_vec_pretty(preferences).map_err(internal)?;
            let mut file = std::fs::File::create(&staged)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            drop(file);
            std::fs::rename(&staged, &self.path)?;
            Ok(())
        })();
        if written.is_err() {
            let _ = std::fs::remove_file(&staged);
        }
        written
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A folder of this test's own, removed when the test is done.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let dir =
                std::env::temp_dir().join(format!("purdungeon-prefs-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn file(&self) -> PreferencesFile {
            PreferencesFile::at(&self.0)
        }

        fn put(&self, text: &str) {
            std::fs::write(self.0.join("preferences.json"), text).unwrap();
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn nothing_saved_yet_is_the_defaults() {
        let dir = TempDir::new();
        let preferences = dir.file().read();
        assert_eq!(preferences, Preferences::default());
        assert_eq!(preferences.scroll, ScrollMode::Auto);
        assert_eq!(preferences.pan_speed, Speed(1.0));
        assert_eq!(preferences.zoom_speed, Speed(1.0));
        assert_eq!(preferences.motion, Motion::System);
        assert!(!preferences.physics_panel);
        assert!(preferences.physics.is_empty());
        // Reading makes no file.
        assert!(std::fs::read_dir(&dir.0).unwrap().next().is_none());
    }

    #[test]
    fn what_is_written_is_what_is_read_back() {
        let dir = TempDir::new();
        let file = dir.file();
        let preferences = Preferences {
            scroll: ScrollMode::Trackpad,
            pan_speed: Speed(1.6),
            zoom_speed: Speed(0.5),
            motion: Motion::Calm,
            physics_panel: true,
            physics: BTreeMap::from([("damping".into(), 0.7), ("bubbleGap".into(), 64.0)]),
        };
        file.write(&preferences).unwrap();
        assert_eq!(file.read(), preferences);

        // The names on disk are the ones the window speaks.
        let text = std::fs::read_to_string(dir.0.join("preferences.json")).unwrap();
        assert!(text.contains(r#""scroll": "trackpad""#), "{text}");
        assert!(text.contains(r#""motion": "calm""#), "{text}");
        assert!(text.contains(r#""pan_speed": 1.6"#), "{text}");

        // A second write takes the first one's place, and nothing is left
        // beside the file.
        file.write(&Preferences::default()).unwrap();
        assert_eq!(file.read(), Preferences::default());
        let beside: Vec<_> = std::fs::read_dir(&dir.0).unwrap().flatten().collect();
        assert_eq!(beside.len(), 1);
    }

    #[test]
    fn the_folder_is_made_when_it_is_not_there() {
        let dir = TempDir::new();
        let file = PreferencesFile::at(&dir.0.join("not").join("yet"));
        file.write(&Preferences::default()).unwrap();
        assert_eq!(file.read(), Preferences::default());
    }

    #[test]
    fn a_file_that_is_not_json_is_the_defaults_and_can_be_written_over() {
        let dir = TempDir::new();
        let file = dir.file();
        for damaged in [
            "",
            "{\"scroll\": \"trackp",
            "not json at all",
            "[1, 2, 3]",
            "null",
        ] {
            dir.put(damaged);
            assert_eq!(file.read(), Preferences::default(), "{damaged:?}");
        }
        let preferences = Preferences {
            motion: Motion::Calm,
            ..Preferences::default()
        };
        file.write(&preferences).unwrap();
        assert_eq!(file.read(), preferences);
    }

    #[test]
    fn a_value_of_the_wrong_kind_is_its_default_and_the_rest_is_kept() {
        let dir = TempDir::new();
        dir.put(
            r#"{
                "scroll": "sideways",
                "pan_speed": "fast",
                "zoom_speed": 2.5,
                "motion": 7,
                "physics_panel": "yes",
                "physics": { "damping": 0.8, "passes": "many", "bubbleGap": null, "rimPad": 60 }
            }"#,
        );
        let preferences = dir.file().read();
        assert_eq!(preferences.scroll, ScrollMode::Auto);
        assert_eq!(preferences.pan_speed, Speed(1.0));
        assert_eq!(preferences.zoom_speed, Speed(2.5));
        assert_eq!(preferences.motion, Motion::System);
        assert!(!preferences.physics_panel);
        assert_eq!(
            preferences.physics,
            BTreeMap::from([("damping".into(), 0.8), ("rimPad".into(), 60.0)])
        );

        // A table of numbers that is no table at all is an empty one.
        dir.put(r#"{ "motion": "calm", "physics": [1, 2] }"#);
        let preferences = dir.file().read();
        assert_eq!(preferences.motion, Motion::Calm);
        assert!(preferences.physics.is_empty());
    }

    #[test]
    fn an_older_file_and_a_newer_one_both_read() {
        let dir = TempDir::new();
        // Older: it knows less than this version does.
        dir.put(r#"{ "scroll": "mouse" }"#);
        let preferences = dir.file().read();
        assert_eq!(preferences.scroll, ScrollMode::Mouse);
        assert_eq!(preferences.pan_speed, Speed(1.0));
        assert!(preferences.physics.is_empty());

        // Newer: it says things this version has no name for.
        dir.put(r#"{ "zoom_speed": 0.4, "theme": "light", "panels": { "left": 320 } }"#);
        let preferences = dir.file().read();
        assert_eq!(preferences.zoom_speed, Speed(0.4));
        assert_eq!(preferences.scroll, ScrollMode::Auto);
    }
}
