use crate::{DomainError, ErrorCode, Result};
use uuid::Uuid;

macro_rules! ids {
    ($($name:ident),+ $(,)?) => {$(
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(Uuid);

        impl $name {
            /// Uses the uuid crate's OS-backed v4 generator, never name-derived.
            pub fn random() -> Self { Self(Uuid::new_v4()) }

            pub fn from_uuid(value: Uuid) -> Result<Self> {
                if value.is_nil() || value.is_max() {
                    return Err(DomainError::new(ErrorCode::InvalidId, "id"));
                }
                Ok(Self(value))
            }

            pub fn as_uuid(self) -> Uuid { self.0 }
        }

        impl std::str::FromStr for $name {
            type Err = DomainError;
            fn from_str(value: &str) -> Result<Self> {
                Self::from_uuid(Uuid::parse_str(value)
                    .map_err(|_| DomainError::new(ErrorCode::InvalidId, "id"))?)
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                self.0.fmt(f)
            }
        }
    )+};
}

ids!(
    NetworkId,
    WakeMethodId,
    ComputerId,
    ProfileId,
    AddressId,
    AccountId,
    CredentialId,
    LocalBindingId
);
