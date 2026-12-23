//! Length-delimited PAX records for workspace bundles.

use std::io::{self, Read};

pub const MAX_PAX: usize = 1024 * 1024;
pub const MAX_XATTR_NAME: usize = 255;
pub const MAX_XATTR_VALUE: usize = 64 * 1024;

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// Read a bounded PAX payload before parsing its records.
pub fn read_payload(reader: &mut impl Read, size: u64) -> io::Result<Vec<u8>> {
    let size = usize::try_from(size).map_err(|_| invalid("PAX payload too large"))?;
    if size > MAX_PAX {
        return Err(invalid("PAX payload too large"));
    }
    let mut payload = vec![0; size];
    reader.read_exact(&mut payload)?;
    Ok(payload)
}

/// Parse by length, since values can contain newline and NUL bytes.
pub fn records(mut payload: &[u8]) -> io::Result<Vec<(&[u8], &[u8])>> {
    if payload.len() > MAX_PAX {
        return Err(invalid("PAX payload too large"));
    }
    let mut result = Vec::new();
    while !payload.is_empty() {
        let space = payload.iter().position(|&b| b == b' ')
            .ok_or_else(|| invalid("PAX record lacks length"))?;
        if space == 0 || !payload[..space].iter().all(u8::is_ascii_digit) {
            return Err(invalid("invalid PAX length"));
        }
        let mut length = 0usize;
        for &digit in &payload[..space] {
            length = length.checked_mul(10)
                .and_then(|n| n.checked_add(usize::from(digit - b'0')))
                .ok_or_else(|| invalid("PAX length overflow"))?;
        }
        if length > payload.len() || length <= space + 2 || payload[length - 1] != b'\n' {
            return Err(invalid("invalid PAX record length"));
        }
        let body = &payload[space + 1..length - 1];
        let equals = body.iter().position(|&b| b == b'=')
            .ok_or_else(|| invalid("PAX record lacks equals"))?;
        if equals == 0 || body[..equals].contains(&0) || body[..equals].contains(&b'\n') {
            return Err(invalid("invalid PAX keyword"));
        }
        result.push((&body[..equals], &body[equals + 1..]));
        payload = &payload[length..];
    }
    Ok(result)
}

/// Decode GNU tar's escaping of percent and equals in an xattr name.
pub fn xattr_name(encoded: &[u8]) -> io::Result<Vec<u8>> {
    let mut name = Vec::with_capacity(encoded.len().min(MAX_XATTR_NAME));
    let mut i = 0;
    while i < encoded.len() {
        let b = if encoded[i] == b'%' {
            if encoded.get(i..i + 3) == Some(b"%25") { i += 3; b'%' }
            else if encoded.get(i..i + 3) == Some(b"%3D") { i += 3; b'=' }
            else { return Err(invalid("invalid xattr escape")); }
        } else {
            let b = encoded[i];
            i += 1;
            b
        };
        if b == 0 || name.len() == MAX_XATTR_NAME {
            return Err(invalid("invalid xattr name"));
        }
        name.push(b);
    }
    if name.is_empty() { return Err(invalid("empty xattr name")); }
    Ok(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_values_are_not_split_at_newlines() {
        let payload = b"13 key=a\n\0=b\n";
        assert_eq!(records(payload).unwrap(), vec![(&b"key"[..], &b"a\n\0=b"[..])]);
    }

    #[test]
    fn malformed_lengths_fail() {
        for data in [&b"0 x=y\n"[..], &b"999 x=y\n"[..], &b"6 x=y!"[..], &b"x x=y\n"[..]] {
            assert!(records(data).is_err());
        }
    }

    #[test]
    fn caps_apply_before_reading() {
        assert!(read_payload(&mut io::empty(), MAX_PAX as u64 + 1).is_err());
        assert!(read_payload(&mut io::empty(), 1).is_err());
        assert!(xattr_name(&vec![b'x'; 256]).is_err());
        assert_eq!(xattr_name(b"user.a%25%3Db").unwrap(), b"user.a%=b");
        assert!(xattr_name(b"user.%00").is_err());
    }
}
