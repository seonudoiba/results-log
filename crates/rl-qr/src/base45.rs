//! Base45 (RFC 9285): the alphabet of QR alphanumeric mode, so a payload of `n` bytes takes
//! about `1.5 n` characters at 5.5 bits each.

use alloc::string::String;
use alloc::vec::Vec;

const ALPHABET: &[u8; 45] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";

pub fn encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(2) * 3);
    let mut push = |n: usize| out.push(ALPHABET[n] as char);
    let (pairs, rest) = data.as_chunks::<2>();
    for &[a, b] in pairs {
        let n = (a as usize) << 8 | b as usize;
        push(n % 45);
        push(n / 45 % 45);
        push(n / 2025);
    }
    if let [a] = rest {
        let n = *a as usize;
        push(n % 45);
        push(n / 45);
    }
    out
}

fn value(c: u8) -> Option<usize> {
    ALPHABET.iter().position(|&a| a == c)
}

/// Decodes Base45, rejecting characters outside the alphabet, a dangling single character,
/// and groups that do not encode a byte value (so each byte string has one encoding).
pub fn decode(s: &str) -> Option<Vec<u8>> {
    let s = s.as_bytes();
    let mut out = Vec::with_capacity(s.len() / 3 * 2 + 1);
    let (triples, rest) = s.as_chunks::<3>();
    for t in triples {
        let n = value(t[0])? + value(t[1])? * 45 + value(t[2])? * 2025;
        if n > 0xffff {
            return None;
        }
        out.extend_from_slice(&(n as u16).to_be_bytes());
    }
    match rest {
        [] => {}
        [a, b] => {
            let n = value(*a)? + value(*b)? * 45;
            if n > 0xff {
                return None;
            }
            out.push(n as u8);
        }
        _ => return None,
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc9285_examples() {
        assert_eq!(encode(b"AB"), "BB8");
        assert_eq!(encode(b"Hello!!"), "%69 VD92EX0");
        assert_eq!(encode(b"base-45"), "UJCLQE7W581");
        assert_eq!(decode("QED8WEX0").unwrap(), b"ietf!");
        assert_eq!(decode("").unwrap(), b"");
        for bad in ["GGW", "ZZ", "A", "abc", "BB8B"] {
            assert!(decode(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn roundtrip_all_lengths() {
        let data: Vec<u8> = (0..=255u8).chain((0..=255u8).rev()).collect();
        for n in 0..data.len() {
            assert_eq!(decode(&encode(&data[..n])).unwrap(), &data[..n]);
        }
    }
}
