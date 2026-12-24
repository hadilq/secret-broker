//! secret-broker: let an AI agent (or any process running as you) USE secrets
//! through allowlisted commands without ever being able to READ them.
//!
//! No panics in non-test code: see the `[lints.clippy]` table in Cargo.toml
//! (unwrap/expect/panic/indexing/slicing/arithmetic... are denied) and the
//! `clippy` flake check, which fails the build on any violation.
//!
//! Initiation may stop the process with an error. After that, a problem is
//! logged and the process keeps running. `runtime` is the only way to start
//! a thread or read a clock, because the std calls panic. `checks.no-halt`
//! rejects a halt buried in non-test code.

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
compile_error!("secret-broker supports Linux and macOS only");

pub mod approve;
pub mod audit;
pub mod caller;
pub mod client;
pub mod config;
pub mod error;
pub mod exechelp;
pub mod gpgcache;
pub mod pin;
pub mod policy;
pub mod proto;
pub mod redact;
pub mod runtime;
pub mod sandbox;
pub mod seatbelt;
pub mod secmem;
pub mod server;
pub mod sops;
pub mod sys;

pub use error::{Error, Result};
