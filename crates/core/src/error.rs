use serde::Serialize;

#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    #[error("parse error: {0}")]
    Parse(String),

    #[error("database error: {0}")]
    Db(#[from] rusqlite::Error),

    /// The file is not one purdungeon reads. The text is a whole sentence
    /// for the user: what the file looks like and what would be read.
    #[error("not understood: {0}")]
    Unrecognized(String),

    /// Something the user gave cannot be used as given: a setting, a
    /// project file. The text is a whole sentence for them.
    #[error("{0}")]
    Invalid(String),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("internal error: {0}")]
    Internal(String),
}

impl Serialize for CoreError {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}
