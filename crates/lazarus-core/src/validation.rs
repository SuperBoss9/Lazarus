use uuid::Uuid;

pub type Result<T> = std::result::Result<T, DomainError>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorCode {
    InvalidId,
    DuplicateId,
    InvalidText,
    InvalidHost,
    InvalidPort,
    InvalidCidr,
    InvalidMac,
    InvalidUrl,
    OutOfRange,
    NotFound,
    ForeignReference,
    InUse,
    InvalidDefault,
    ExplicitRemapRequired,
}

/// Contains codes/field paths/IDs only; never stores raw invalid input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DomainError {
    pub code: ErrorCode,
    pub field: &'static str,
    pub object: Option<Uuid>,
    pub related: Vec<Uuid>,
}

impl DomainError {
    pub(crate) fn new(code: ErrorCode, field: &'static str) -> Self {
        Self {
            code,
            field,
            object: None,
            related: Vec::new(),
        }
    }

    pub(crate) fn at(mut self, id: Uuid) -> Self {
        self.object = Some(id);
        self
    }

    pub(crate) fn related(mut self, ids: impl IntoIterator<Item = Uuid>) -> Self {
        self.related = ids.into_iter().collect();
        self
    }
}

impl std::fmt::Display for DomainError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}: {}", self.code, self.field)
    }
}

impl std::error::Error for DomainError {}

pub(crate) fn text(
    value: &str,
    field: &'static str,
    max: usize,
    multiline: bool,
    required: bool,
) -> Result<String> {
    if value
        .chars()
        .any(|c| c.is_control() && !(multiline && matches!(c, '\n' | '\r' | '\t')))
    {
        return Err(DomainError::new(ErrorCode::InvalidText, field));
    }
    let value = value.trim();
    if (required && value.is_empty()) || value.chars().count() > max {
        return Err(DomainError::new(ErrorCode::InvalidText, field));
    }
    Ok(value.to_owned())
}
