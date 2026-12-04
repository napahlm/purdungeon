//! Working out what the user handed over: files are identified by content,
//! and folders are searched for the files in them that are network data.

use std::path::{Path, PathBuf};

use serde::Serialize;

use super::{detect, Format, SourceKind};
use crate::{project, CoreError};

/// One file the user handed over, and what it is.
#[derive(Debug, Clone, Serialize)]
pub struct InputFile {
    pub path: String,
    /// `Format::id()`, `project` for a purdungeon project, or `None` when
    /// the file is not one purdungeon reads.
    pub format: Option<&'static str>,
    pub format_label: Option<&'static str>,
    /// `capture`, `scan`, `table`, `inventory` or `project`. A project is
    /// opened, not added: it is a whole session of its own.
    pub kind: Option<&'static str>,
    /// Why it cannot be read, as a sentence for the user.
    pub problem: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Inputs {
    /// The files to load, in the order to load them.
    pub files: Vec<InputFile>,
    /// Files inside folders that are not network data and were left out
    /// without a row of their own.
    pub ignored: usize,
}

/// How deep a folder is searched, and how many files it may contribute:
/// enough for an engagement's working directory, not a disk.
const MAX_FOLDER_DEPTH: usize = 4;
const MAX_FOLDER_FILES: usize = 2000;

fn hidden(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.starts_with('.'))
}

/// Every regular file under `dir`, sorted by path so a folder always loads
/// in the same order. Hidden files and folders are skipped.
fn walk(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.filter_map(Result::ok).map(|e| e.path()).collect();
    paths.sort();
    for path in paths {
        if out.len() >= MAX_FOLDER_FILES || hidden(&path) {
            continue;
        }
        if path.is_dir() {
            if depth < MAX_FOLDER_DEPTH {
                walk(&path, depth + 1, out);
            }
        } else if path.is_file() {
            out.push(path);
        }
    }
}

fn describe(path: &Path, format: Result<Format, CoreError>) -> InputFile {
    let path = path.to_string_lossy().into_owned();
    match format {
        Ok(format) => InputFile {
            path,
            format: Some(format.id()),
            format_label: Some(format.label()),
            kind: Some(format.kind().id()),
            problem: None,
        },
        Err(error) => InputFile {
            path,
            format: None,
            format_label: None,
            kind: None,
            problem: Some(match error {
                CoreError::Unrecognized(reason) => reason,
                CoreError::Io(_) => {
                    "This file could not be opened. Check that it still exists and is readable."
                        .to_string()
                }
                other => other.to_string(),
            }),
        },
    }
}

/// Load order within one drop: captures first, since they are what the rest
/// is matched against, then the richest description of each scan, so a
/// run's XML is read before its text outputs are recognised as the same
/// run. The sort is stable: otherwise files keep the order they came in.
fn load_rank(file: &InputFile) -> (u8, u8) {
    if file.kind == Some(PROJECT) {
        // A project is opened before anything is added to it.
        return (0, 0);
    }
    match file.format.and_then(Format::from_id) {
        Some(format) if format.kind() == SourceKind::Capture => (1, 0),
        Some(format) => (2, u8::MAX - format.info().richness),
        None => (3, 0),
    }
}

/// The `format` and `kind` of a project file in an [`InputFile`].
pub const PROJECT: &str = "project";

/// A project file named outright. One this build cannot open still gets
/// its row, saying why.
fn describe_project(path: &Path) -> InputFile {
    InputFile {
        path: path.to_string_lossy().into_owned(),
        format: Some(PROJECT),
        format_label: Some(project::LABEL),
        kind: Some(PROJECT),
        problem: project::check(path).err().map(|e| e.to_string()),
    }
}

/// Identify every path the user handed over. A file named outright always
/// gets an answer, even if the answer is that it is not understood; of a
/// folder's contents, only the network data is listed and the rest counted.
#[must_use]
pub fn inspect(paths: &[PathBuf]) -> Inputs {
    let mut files = Vec::new();
    let mut ignored = 0;
    for path in paths {
        if path.is_dir() {
            let mut inside = Vec::new();
            walk(path, 0, &mut inside);
            for file in inside {
                match detect(&file) {
                    Ok(format) => files.push(describe(&file, Ok(format))),
                    Err(_) => ignored += 1,
                }
            }
        } else if project::is_project_file(path) {
            // Only a project named outright is opened; one that happens to
            // sit in a dropped folder is counted with the rest.
            files.push(describe_project(path));
        } else {
            files.push(describe(path, detect(path)));
        }
    }
    files.sort_by_key(load_rank);
    Inputs { files, ignored }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NMAP_XML: &str = "<?xml version=\"1.0\"?>\n<nmaprun scanner=\"nmap\" version=\"7.94\">";
    const GREPABLE: &str = "# Nmap 7.94 scan initiated Tue Nov 14 22:23:20 2023 as: nmap -oA x \
                            192.0.2.0/24\nHost: 192.0.2.1 ()\tStatus: Up\n";

    fn names(inputs: &Inputs) -> Vec<(String, Option<&'static str>)> {
        inputs
            .files
            .iter()
            .map(|f| {
                let name = Path::new(&f.path)
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
                    .into_owned();
                (name, f.format)
            })
            .collect()
    }

    #[test]
    fn a_folder_gives_up_its_network_data_in_load_order() {
        let dir = std::env::temp_dir().join(format!("purdungeon-inputs-{}", std::process::id()));
        let nested = dir.join("scans/day-2");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::create_dir_all(dir.join(".git")).unwrap();
        let write = |path: PathBuf, bytes: &[u8]| std::fs::write(path, bytes).unwrap();
        write(dir.join("a-scan.gnmap"), GREPABLE.as_bytes());
        write(dir.join("b-scan.xml"), NMAP_XML.as_bytes());
        write(dir.join("report.docx"), b"PK\x03\x04 not a scan");
        write(dir.join("README.md"), b"# Notes\n\nNothing to see.\n");
        write(dir.join(".DS_Store"), b"\0\0\0\x01Bud1");
        write(dir.join(".git/config"), NMAP_XML.as_bytes());
        write(
            nested.join("span.pcap"),
            &[0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0],
        );

        let loose = dir.join("README.md");
        let inputs = inspect(&[dir.clone(), loose]);
        assert_eq!(
            names(&inputs),
            vec![
                // The capture first, then the richer scan output, then the
                // poorer, then the file named outright that is not understood.
                ("span.pcap".to_string(), Some("pcap")),
                ("b-scan.xml".to_string(), Some("nmap-xml")),
                ("a-scan.gnmap".to_string(), Some("nmap-grepable")),
                ("README.md".to_string(), None),
            ]
        );
        // Inside the folder, the document and the notes are only counted;
        // hidden files and folders are not even that.
        assert_eq!(inputs.ignored, 2);
        let problem = inputs.files[3].problem.as_deref().unwrap();
        assert!(problem.contains("purdungeon reads"), "{problem}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_file_that_is_gone_says_so() {
        let inputs = inspect(&[PathBuf::from("/nonexistent/purdungeon/scan.xml")]);
        assert_eq!(inputs.files.len(), 1);
        let problem = inputs.files[0].problem.as_deref().unwrap();
        assert!(problem.contains("could not be opened"), "{problem}");
    }
}
