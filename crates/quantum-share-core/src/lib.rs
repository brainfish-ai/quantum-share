//! Quantum Share Core Cryptography Library
//!
//! Post-quantum secure secret sharing using ML-KEM-768 (NIST FIPS 203)
//! and XChaCha20-Poly1305 authenticated encryption.

pub mod classic;
pub mod error;
pub mod pqc;
pub mod types;
pub mod utils;

pub use classic::*;
pub use error::{Error, Result};
pub use pqc::*;
pub use types::*;
pub use utils::*;

#[cfg(test)]
mod tests;
