//! Networking layer of the native mesh protocol (§0.7). It performs no I/O,
//! starts no threads and reads no clock; the host supplies every event.
#![forbid(unsafe_code)]

mod source;

pub use source::{SourceIndex, VERIFIED_PER_MEMBER};
