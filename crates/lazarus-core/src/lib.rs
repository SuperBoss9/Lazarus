//! Domain model, validation, open configuration and sealed container codec.
#![forbid(unsafe_code)]

mod catalog;
mod config;
mod credentials;
mod crypto;
mod duplication;
mod hotspot;
mod ids;
mod merge;
mod model;
mod query;
mod revision;
mod validation;
mod values;
mod wol;

pub use catalog::*;
pub use config::*;
pub use credentials::*;
pub use crypto::*;
pub use duplication::*;
pub use hotspot::*;
pub use ids::*;
pub use merge::*;
pub use model::*;
pub use query::*;
pub use revision::*;
pub use validation::{DomainError, ErrorCode, Result};
pub use values::*;
pub use wol::*;
