use crate::{CredentialId, LocalBindingId};

/// References only. There is deliberately no secret material or resolver API.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CredentialSource {
    #[default]
    Ask,
    WindowsExisting(LocalBindingId),
    PortableVault(CredentialId),
}

/// UI acknowledgement only: NOT a grant, identity check, vault scope or token.
/// A future provider must independently validate target, identity and scope
/// on every use, regardless of this value. No `can_use_secret` API exists.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RecipientReview {
    #[default]
    Required,
    Acknowledged,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CredentialCopy {
    #[default]
    Clear,
    /// Keeps an opaque reference, never copies a secret or its authorization.
    RetainReferencesRequiringAuthorization,
}

impl CredentialCopy {
    pub(crate) fn source(self, source: CredentialSource) -> CredentialSource {
        match self {
            Self::Clear => CredentialSource::Ask,
            Self::RetainReferencesRequiringAuthorization => source,
        }
    }
}
