//! C2SP `tlog-witness` request format:
//!
//! ```text
//! old <size>\n
//! <base64 proof hash>\n      (zero or more)
//! \n
//! <signed checkpoint note>
//! ```
//!
//! Responses: `200` with the cosignature line(s); `409 Conflict` with the witness's current
//! size as decimal text (`Content-Type: text/x.tlog.size`); `400`, `403`, `404`, `422` on errors.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use rl_merkle::Hash;

pub const PATH: &str = "/add-checkpoint";
pub const SIZE_CONTENT_TYPE: &str = "text/x.tlog.size";
/// Longest consistency proof for a tree of up to 2^63 entries, with margin.
pub const MAX_PROOF: usize = 64;
/// Request body limit.
pub const MAX_BODY: usize = 16 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddCheckpoint {
    pub old: u64,
    pub proof: Vec<Hash>,
    /// The full signed note.
    pub checkpoint: String,
}

impl AddCheckpoint {
    pub fn encode(&self) -> String {
        let mut s = format!("old {}\n", self.old);
        for h in &self.proof {
            s.push_str(&B64.encode(h));
            s.push('\n');
        }
        s.push('\n');
        s.push_str(&self.checkpoint);
        s
    }

    pub fn parse(body: &str) -> Result<Self, String> {
        let (head, checkpoint) = body
            .split_once("\n\n")
            .ok_or("missing blank line before checkpoint")?;
        let mut lines = head.split('\n');
        let old = lines
            .next()
            .and_then(|l| l.strip_prefix("old "))
            .ok_or("first line must be \"old <size>\"")?;
        if old.is_empty()
            || !old.bytes().all(|b| b.is_ascii_digit())
            || (old.len() > 1 && old.starts_with('0'))
        {
            return Err("bad old size".into());
        }
        let old: u64 = old.parse().map_err(|_| "bad old size")?;
        let mut proof = Vec::new();
        for l in lines {
            if proof.len() == MAX_PROOF {
                return Err("consistency proof too long".into());
            }
            let h: Hash = B64
                .decode(l)
                .ok()
                .and_then(|v| v.try_into().ok())
                .ok_or("bad proof hash")?;
            proof.push(h);
        }
        Ok(Self {
            old,
            proof,
            checkpoint: checkpoint.to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let r = AddCheckpoint {
            old: 15,
            proof: vec![[1u8; 32], [2u8; 32]],
            checkpoint: "o\n20\nAAAA\n\n— o sig\n".into(),
        };
        assert_eq!(AddCheckpoint::parse(&r.encode()).unwrap(), r);
        let empty = AddCheckpoint {
            old: 0,
            proof: vec![],
            checkpoint: "x\n".into(),
        };
        assert_eq!(empty.encode(), "old 0\n\nx\n");
        assert_eq!(AddCheckpoint::parse(&empty.encode()).unwrap(), empty);
        for bad in [
            "old 1\nx\n",
            "new 1\n\nx",
            "old 01\n\nx",
            "old -1\n\nx",
            "old 1\nnotb64\n\nx",
        ] {
            assert!(AddCheckpoint::parse(bad).is_err(), "{bad:?}");
        }
    }
}
