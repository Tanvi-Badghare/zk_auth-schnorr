//! zk_auth
//!
//! A research-oriented zero-knowledge authentication library implementing
//! the Schnorr identification protocol, made non-interactive with the
//! Fiat–Shamir transform, over the Ristretto255 group.
//!
//! # Overview
//!
//! This crate provides:
//!
//! - Schnorr proofs of knowledge of a discrete logarithm
//! - A domain-separated Fiat–Shamir transcript
//! - Registration and challenge–response authentication with single-use nonces
//! - Replay, cross-user, cross-protocol and forged-nonce rejection
//!
//! ⚠️ **Security Notice**
//!
//! This library is experimental and intended for research and learning.
//! It has **NOT been audited** and MUST NOT be used in production systems.
//!
//! ## Quick Example
//!
//! ```rust
//! use zk_auth::models::keypair::Keypair;
//! use zk_auth::protocol::registration::{RegistrationRequest, Registry};
//! use zk_auth::protocol::authentication::{AuthProof, Authenticator};
//! use rand::rngs::OsRng;
//!
//! // Generate a keypair
//! let keypair = Keypair::generate(&mut OsRng).unwrap();
//!
//! // Register
//! let req = RegistrationRequest::new("alice", &keypair, &mut OsRng).unwrap();
//! let mut registry = Registry::new();
//! registry.register(req).unwrap();
//!
//! // Authenticate
//! let mut auth = Authenticator::new(&registry);
//! let challenge = auth.issue_challenge("alice", &mut OsRng).unwrap();
//! let proof = AuthProof::new(&challenge, &keypair, &mut OsRng).unwrap();
//! let result = auth.verify(&proof, &challenge).unwrap();
//!
//! assert_eq!(result.username, "alice");
//! ```
//!
//! # Protocol
//!
//! The protocol follows the classical Schnorr identification flow:
//!
//! ```text
//! Prover                Verifier
//!   |                      |
//!   | ---- commitment ---> |
//!   | <---- challenge ---- |
//!   | ---- response -----> |
//!   |                      |
//! ```
//!
//! Security relies on the hardness of the
//! **discrete logarithm problem over Ristretto255**.

#![forbid(unsafe_code)]

pub mod auth;
pub mod config;
pub mod crypto;
pub mod errors;
pub mod models;
pub mod protocol;

// Test utilities.
//
// `DeterministicRng` is NOT cryptographically secure. It is compiled only
// for this crate's own unit tests, or when the `test-utils` feature is
// enabled (the integration tests and benches turn it on through the
// self dev-dependency in Cargo.toml). Normal builds never contain it.
#[cfg(any(test, feature = "test-utils"))]
pub mod test_utils;

pub use errors::{Result, ZkAuthError};
