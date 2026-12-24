//! The small subset of deterministic CBOR (RFC 8949 §4.2.1) that Results Log uses: unsigned
//! integers, byte strings, text strings and maps with unsigned-integer keys.
//!
//! The decoder accepts exactly one encoding per value: shortest-form lengths and integers,
//! definite lengths, map keys strictly increasing (which for unsigned keys is the canonical
//! bytewise order), valid UTF-8, and no trailing bytes. Anything else is rejected, so
//! re-encoding a decoded value always gives back the same bytes, and signatures over the
//! encoding are unambiguous.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    Uint(u64),
    Bytes(Vec<u8>),
    Text(String),
    Map(Map),
}

/// A map with unsigned-integer keys, kept in canonical order.
pub type Map = BTreeMap<u64, Value>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CborError {
    Truncated,
    TrailingBytes,
    /// Not the shortest encoding of an integer or length.
    NonCanonical,
    /// Map keys not strictly increasing.
    KeyOrder,
    /// Indefinite lengths, negative integers, floats, tags, arrays or simple values.
    Unsupported,
    BadUtf8,
    TooDeep,
    TooLong,
}

impl fmt::Display for CborError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            CborError::Truncated => "CBOR: truncated",
            CborError::TrailingBytes => "CBOR: trailing bytes",
            CborError::NonCanonical => "CBOR: non-canonical integer or length",
            CborError::KeyOrder => "CBOR: map keys not in canonical order",
            CborError::Unsupported => "CBOR: unsupported item",
            CborError::BadUtf8 => "CBOR: invalid UTF-8",
            CborError::TooDeep => "CBOR: nesting too deep",
            CborError::TooLong => "CBOR: item too long",
        })
    }
}

impl core::error::Error for CborError {}

const MAX_DEPTH: usize = 4;

fn head(out: &mut Vec<u8>, major: u8, n: u64) {
    let m = major << 5;
    if n < 24 {
        out.push(m | n as u8);
    } else if n <= 0xff {
        out.extend_from_slice(&[m | 24, n as u8]);
    } else if n <= 0xffff {
        out.push(m | 25);
        out.extend_from_slice(&(n as u16).to_be_bytes());
    } else if n <= 0xffff_ffff {
        out.push(m | 26);
        out.extend_from_slice(&(n as u32).to_be_bytes());
    } else {
        out.push(m | 27);
        out.extend_from_slice(&n.to_be_bytes());
    }
}

pub fn encode_into(v: &Value, out: &mut Vec<u8>) {
    match v {
        Value::Uint(n) => head(out, 0, *n),
        Value::Bytes(b) => {
            head(out, 2, b.len() as u64);
            out.extend_from_slice(b);
        }
        Value::Text(s) => {
            head(out, 3, s.len() as u64);
            out.extend_from_slice(s.as_bytes());
        }
        Value::Map(m) => encode_map_into(m, out),
    }
}

pub fn encode_map_into(m: &Map, out: &mut Vec<u8>) {
    head(out, 5, m.len() as u64);
    for (k, v) in m {
        head(out, 0, *k);
        encode_into(v, out);
    }
}

pub fn encode(v: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    encode_into(v, &mut out);
    out
}

pub fn encode_map(m: &Map) -> Vec<u8> {
    let mut out = Vec::new();
    encode_map_into(m, &mut out);
    out
}

struct Reader<'a> {
    data: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], CborError> {
        if self.data.len() < n {
            return Err(CborError::Truncated);
        }
        let (a, b) = self.data.split_at(n);
        self.data = b;
        Ok(a)
    }

    fn head(&mut self) -> Result<(u8, u64), CborError> {
        let b = self.take(1)?[0];
        let major = b >> 5;
        let info = b & 0x1f;
        let n = match info {
            0..=23 => info as u64,
            24 => {
                let n = self.take(1)?[0] as u64;
                if n < 24 {
                    return Err(CborError::NonCanonical);
                }
                n
            }
            25 => {
                let n = u16::from_be_bytes(self.take(2)?.try_into().unwrap()) as u64;
                if n <= 0xff {
                    return Err(CborError::NonCanonical);
                }
                n
            }
            26 => {
                let n = u32::from_be_bytes(self.take(4)?.try_into().unwrap()) as u64;
                if n <= 0xffff {
                    return Err(CborError::NonCanonical);
                }
                n
            }
            27 => {
                let n = u64::from_be_bytes(self.take(8)?.try_into().unwrap());
                if n <= 0xffff_ffff {
                    return Err(CborError::NonCanonical);
                }
                n
            }
            _ => return Err(CborError::Unsupported),
        };
        Ok((major, n))
    }

    fn len(&self, n: u64) -> Result<usize, CborError> {
        if n > self.data.len() as u64 {
            return Err(CborError::TooLong);
        }
        Ok(n as usize)
    }

    fn value(&mut self, depth: usize) -> Result<Value, CborError> {
        let (major, n) = self.head()?;
        match major {
            0 => Ok(Value::Uint(n)),
            2 => {
                let n = self.len(n)?;
                Ok(Value::Bytes(self.take(n)?.to_vec()))
            }
            3 => {
                let n = self.len(n)?;
                let b = self.take(n)?;
                let s = core::str::from_utf8(b).map_err(|_| CborError::BadUtf8)?;
                Ok(Value::Text(s.into()))
            }
            5 => {
                if depth >= MAX_DEPTH {
                    return Err(CborError::TooDeep);
                }
                // Each pair takes at least two bytes.
                if n > (self.data.len() / 2) as u64 {
                    return Err(CborError::TooLong);
                }
                let mut m = Map::new();
                let mut last: Option<u64> = None;
                for _ in 0..n {
                    let (kmaj, k) = self.head()?;
                    if kmaj != 0 {
                        return Err(CborError::Unsupported);
                    }
                    if last.is_some_and(|l| k <= l) {
                        return Err(CborError::KeyOrder);
                    }
                    last = Some(k);
                    let v = self.value(depth + 1)?;
                    m.insert(k, v);
                }
                Ok(Value::Map(m))
            }
            _ => Err(CborError::Unsupported),
        }
    }
}

/// Decodes exactly one canonical value from `data`.
pub fn decode(data: &[u8]) -> Result<Value, CborError> {
    let mut r = Reader { data };
    let v = r.value(0)?;
    if !r.data.is_empty() {
        return Err(CborError::TrailingBytes);
    }
    Ok(v)
}

/// Decodes a canonical top-level map.
pub fn decode_map(data: &[u8]) -> Result<Map, CborError> {
    match decode(data)? {
        Value::Map(m) => Ok(m),
        _ => Err(CborError::Unsupported),
    }
}

/// Typed access to map fields, for decoding structures.
pub struct Fields(pub Map);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldError(pub u64, pub &'static str);

impl fmt::Display for FieldError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "field {}: {}", self.0, self.1)
    }
}

impl Fields {
    pub fn uint(&mut self, k: u64) -> Result<u64, FieldError> {
        self.opt_uint(k)?.ok_or(FieldError(k, "missing"))
    }
    pub fn opt_uint(&mut self, k: u64) -> Result<Option<u64>, FieldError> {
        match self.0.remove(&k) {
            None => Ok(None),
            Some(Value::Uint(n)) => Ok(Some(n)),
            Some(_) => Err(FieldError(k, "want unsigned integer")),
        }
    }
    pub fn bytes<const N: usize>(&mut self, k: u64) -> Result<[u8; N], FieldError> {
        self.opt_bytes(k)?.ok_or(FieldError(k, "missing"))
    }
    pub fn opt_bytes<const N: usize>(&mut self, k: u64) -> Result<Option<[u8; N]>, FieldError> {
        match self.0.remove(&k) {
            None => Ok(None),
            Some(Value::Bytes(b)) => b
                .try_into()
                .map(Some)
                .map_err(|_| FieldError(k, "wrong byte length")),
            Some(_) => Err(FieldError(k, "want byte string")),
        }
    }
    pub fn text(&mut self, k: u64) -> Result<String, FieldError> {
        self.opt_text(k)?.ok_or(FieldError(k, "missing"))
    }
    pub fn opt_text(&mut self, k: u64) -> Result<Option<String>, FieldError> {
        match self.0.remove(&k) {
            None => Ok(None),
            Some(Value::Text(s)) => Ok(Some(s)),
            Some(_) => Err(FieldError(k, "want text")),
        }
    }
    /// Fails if any field was not consumed.
    pub fn finish(self) -> Result<(), FieldError> {
        match self.0.keys().next() {
            Some(&k) => Err(FieldError(k, "unknown field")),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn rfc8949_examples() {
        let cases: &[(u64, &[u8])] = &[
            (0, &[0x00]),
            (23, &[0x17]),
            (24, &[0x18, 0x18]),
            (100, &[0x18, 0x64]),
            (1000, &[0x19, 0x03, 0xe8]),
            (1000000, &[0x1a, 0x00, 0x0f, 0x42, 0x40]),
            (
                1000000000000,
                &[0x1b, 0x00, 0x00, 0x00, 0xe8, 0xd4, 0xa5, 0x10, 0x00],
            ),
            (
                u64::MAX,
                &[0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
            ),
        ];
        for (n, enc) in cases {
            assert_eq!(encode(&Value::Uint(*n)), *enc);
            assert_eq!(decode(enc).unwrap(), Value::Uint(*n));
        }
        assert_eq!(
            encode(&Value::Text("IETF".into())),
            [0x64, 0x49, 0x45, 0x54, 0x46]
        );
        let mut m = Map::new();
        m.insert(2, Value::Uint(3));
        m.insert(1, Value::Uint(2));
        assert_eq!(encode(&Value::Map(m)), [0xa2, 0x01, 0x02, 0x02, 0x03]);
    }

    #[test]
    fn rejects_non_canonical() {
        let bad: &[(&[u8], CborError)] = &[
            (&[0x18, 0x17], CborError::NonCanonical),
            (&[0x19, 0x00, 0xff], CborError::NonCanonical),
            (&[0x1a, 0x00, 0x00, 0xff, 0xff], CborError::NonCanonical),
            (
                &[0x1b, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff],
                CborError::NonCanonical,
            ),
            (&[0x58, 0x01, 0x00], CborError::NonCanonical),
            (&[0xa2, 0x02, 0x00, 0x01, 0x00], CborError::KeyOrder),
            (&[0xa2, 0x01, 0x00, 0x01, 0x00], CborError::KeyOrder),
            (&[0x5f, 0x41, 0x00, 0xff], CborError::Unsupported),
            (&[0x20], CborError::Unsupported),
            (&[0x80], CborError::Unsupported),
            (&[0xf5], CborError::Unsupported),
            (&[0xc1, 0x00], CborError::Unsupported),
            (&[0xa1, 0x61, 0x61, 0x00], CborError::Unsupported),
            (&[0x62, 0xc3, 0x28], CborError::BadUtf8),
            (&[0x00, 0x00], CborError::TrailingBytes),
            (&[0x43, 0x00], CborError::TooLong),
            (&[0x1a, 0x00], CborError::Truncated),
            (
                &[
                    0xa1, 0x00, 0xa1, 0x00, 0xa1, 0x00, 0xa1, 0x00, 0xa1, 0x00, 0x00,
                ],
                CborError::TooDeep,
            ),
        ];
        for (b, e) in bad {
            assert_eq!(decode(b), Err(*e), "{b:02x?}");
        }
        // Huge declared lengths must not allocate.
        assert_eq!(
            decode(&[0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]),
            Err(CborError::TooLong)
        );
        assert_eq!(
            decode(&[0xbb, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]),
            Err(CborError::TooLong)
        );
        let _ = vec![0u8; 0];
    }
}
