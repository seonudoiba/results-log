//! How a log decides which entries it accepts.
//!
//! Validation runs twice:
//! * [`EntryValidator::precheck`] at submission: cheap, stateless checks so a bad entry is
//!   refused at once with a clear error.
//! * [`BatchCheck::check`] at integration, in log order, against the state as of the entry's
//!   index (including earlier entries of the same batch). Entries that fail here are recorded
//!   as rejected and never logged.

/// Read access to validator metadata stored for already-integrated indices.
pub trait MetaView {
    fn meta(&self, index: u64) -> Option<Vec<u8>>;
}

/// Checks the entries of one batch in order. Dropped without effect if the batch is not
/// committed.
pub trait BatchCheck {
    /// Checks the entry that would get `index`. On success returns metadata to store, as
    /// `(index, data)` pairs: for this entry, or updates for earlier ones.
    fn check(&mut self, index: u64, entry: &[u8]) -> Result<Vec<(u64, Vec<u8>)>, String>;
}

pub trait EntryValidator: Send + Sync + 'static {
    /// Checks a submitted entry. `principal` is who the API authenticated the submitter as.
    fn precheck(&self, entry: &[u8], principal: &str) -> Result<(), String>;

    /// Starts checking a batch against the log as integrated so far.
    fn begin_batch<'a>(&'a self, meta: &'a dyn MetaView) -> Box<dyn BatchCheck + 'a>;

    /// Called for each entry once its batch is durably committed, in log order.
    fn committed(&self, _index: u64, _entry: &[u8]) {}

    /// A key under which the entry can be found later (`/v1/entries`), or `None`. For document
    /// logs: issuer id ‖ `doc_ref`, so issuers find their entries by document number.
    fn lookup_key(&self, _entry: &[u8]) -> Option<Vec<u8>> {
        None
    }

    /// If true, [`EntryValidator::committed`] is also called for every entry already in the
    /// log when the sequencer starts (for validators that keep their state in memory).
    fn needs_replay(&self) -> bool {
        false
    }
}

/// Accepts any entry within the size limit. For development and tests only.
pub struct AcceptAll;

struct AcceptBatch;

impl BatchCheck for AcceptBatch {
    fn check(&mut self, _index: u64, _entry: &[u8]) -> Result<Vec<(u64, Vec<u8>)>, String> {
        Ok(Vec::new())
    }
}

impl EntryValidator for AcceptAll {
    fn precheck(&self, _entry: &[u8], _principal: &str) -> Result<(), String> {
        Ok(())
    }

    fn begin_batch<'a>(&'a self, _meta: &'a dyn MetaView) -> Box<dyn BatchCheck + 'a> {
        Box::new(AcceptBatch)
    }
}
