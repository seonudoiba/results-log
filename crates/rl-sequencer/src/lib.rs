//! The Results Log sequencer: pending pool, batching, tile writing, signed checkpoints.
//!
//! See technical documentation §9. Witness cosigning (M3) and issuer-registry validation (M2)
//! plug in later through [`sequencer::EntryValidator`] and the publish step.

#![forbid(unsafe_code)]

pub mod api;
pub mod config;
pub mod db;
pub mod edge;
pub mod follow;
pub mod proofs;
pub mod sequencer;
pub mod validate;
pub mod validators;
pub mod witnesses;

pub use sequencer::{
    AcceptAll, EntryValidator, Error, Published, Sequencer, SequencerConfig, Submitted,
};
