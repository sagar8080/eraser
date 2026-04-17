use thiserror::Error;

#[derive(Debug, Error)]
pub enum ScanError {
    #[error("git error: {0}")]
    Git(#[from] git2::Error),
    #[error("rules error: {0}")]
    Rules(#[from] eraser_rules::RulesError),
    #[error("repository path is not a git work tree: {0}")]
    NotARepo(String),
}
