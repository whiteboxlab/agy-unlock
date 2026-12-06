use thiserror::Error;

#[derive(Debug, Error)]
pub enum UnlockError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("unsupported or invalid executable format: {0}")]
    BinaryFormat(String),

    #[error("Go pclntab not found or corrupted: {0}")]
    Pclntab(String),

    #[error("instruction decode/encode error: {0}")]
    Instruction(String),

    #[error("patch validation failed: {0}")]
    Validation(String),

    #[error("target file is locked by running process(es): {0}")]
    FileLocked(String),

    #[error("undo journal error: {0}")]
    Journal(String),

    #[error("rule manifest error: {0}")]
    RuleSpec(String),

    #[error("configuration error: {0}")]
    Config(String),

    #[error("code signing failed: {0}")]
    CodeSign(String),

    #[error("service management failed: {0}")]
    Service(String),

    #[error("no Antigravity targets found (pass --target <path> to specify explicitly)")]
    NoTargets,
}

pub type Result<T> = std::result::Result<T, UnlockError>;

impl UnlockError {
    pub fn exit_code(&self) -> i32 {
        match self {
            UnlockError::Validation(_) => 2,
            UnlockError::FileLocked(_) => 3,
            UnlockError::NoTargets => 4,
            UnlockError::Pclntab(_) | UnlockError::BinaryFormat(_) => 5,
            UnlockError::Journal(_) => 6,
            _ => 1,
        }
    }
}
