use std::path::PathBuf;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("I/O error at {path:?}: {source}")]
    Io {
        path: Option<PathBuf>,
        #[source]
        source: std::io::Error,
    },

    #[error("configuration parse error: {0}")]
    ConfigParse(#[from] toml::de::Error),

    #[error("configuration serialize error: {0}")]
    ConfigSerialize(#[from] toml::ser::Error),

    #[error("database error: {0}")]
    Database(#[from] rusqlite::Error),

    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("keyword matcher build error: {0}")]
    KeywordMatcher(#[from] aho_corasick::BuildError),

    #[error("invalid configuration: {0}")]
    InvalidConfig(String),

    #[error("classifier error: {0}")]
    Classifier(String),

    #[error("notification error: {0}")]
    Notification(String),
}

pub type Result<T> = std::result::Result<T, CoreError>;
