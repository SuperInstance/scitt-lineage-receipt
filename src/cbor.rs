//! Strict definite-length CBOR for the receipt subset this crate reads.
//!
//! Integers use the shortest form. Indefinite lengths, floats, and tags
//! other than COSE_Sign1 tag 18 are refused.

/// Why a CBOR value was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CborError {
    /// Input ended inside a value.
    Truncated,
    /// Bytes remain after the top-level value.
    Trailing,
    /// A length or integer was not in the shortest form.
    NonCanonical,
    /// The value is outside the subset this crate reads.
    Unsupported,
}

/// One decoded CBOR value from the receipt subset.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Cbor {
    /// Unsigned integer.
    Uint(u64),
    /// Negative integer, stored as the COSE label value.
    Nint(i64),
    /// Byte string.
    Bytes(Vec<u8>),
    /// Text string.
    Text(String),
    /// Array.
    Array(Vec<Cbor>),
    /// Map with integer keys, in input order.
    Map(Vec<(i64, Cbor)>),
    /// Tag 18 around one value.
    Tag18(Box<Cbor>),
    /// Null.
    Null,
}

/// Decode one CBOR value and require that it consumes the whole input.
pub fn decode_exact(bytes: &[u8]) -> Result<Cbor, CborError> {
    let mut pos = 0;
    let value = decode_at(bytes, &mut pos)?;
    if pos != bytes.len() {
        return Err(CborError::Trailing);
    }
    Ok(value)
}

fn decode_at(bytes: &[u8], pos: &mut usize) -> Result<Cbor, CborError> {
    let initial = *bytes.get(*pos).ok_or(CborError::Truncated)?;
    *pos += 1;
    let major = initial >> 5;
    let additional = initial & 0x1f;
    if additional == 31 {
        return Err(CborError::Unsupported);
    }
    let arg = read_arg(bytes, pos, additional)?;
    match major {
        0 => Ok(Cbor::Uint(arg)),
        1 => {
            let value = -1i64 - i64::try_from(arg).map_err(|_| CborError::Unsupported)?;
            Ok(Cbor::Nint(value))
        }
        2 => {
            let len = usize::try_from(arg).map_err(|_| CborError::Unsupported)?;
            let slice = take(bytes, pos, len)?;
            Ok(Cbor::Bytes(slice.to_vec()))
        }
        3 => {
            let len = usize::try_from(arg).map_err(|_| CborError::Unsupported)?;
            let slice = take(bytes, pos, len)?;
            let text = std::str::from_utf8(slice).map_err(|_| CborError::Unsupported)?;
            Ok(Cbor::Text(text.to_string()))
        }
        4 => {
            let len = usize::try_from(arg).map_err(|_| CborError::Unsupported)?;
            let mut items = Vec::with_capacity(len);
            for _ in 0..len {
                items.push(decode_at(bytes, pos)?);
            }
            Ok(Cbor::Array(items))
        }
        5 => {
            let len = usize::try_from(arg).map_err(|_| CborError::Unsupported)?;
            let mut items = Vec::with_capacity(len);
            for _ in 0..len {
                let key = match decode_at(bytes, pos)? {
                    Cbor::Uint(n) => i64::try_from(n).map_err(|_| CborError::Unsupported)?,
                    Cbor::Nint(n) => n,
                    _ => return Err(CborError::Unsupported),
                };
                if items.iter().any(|(seen, _)| *seen == key) {
                    return Err(CborError::Unsupported);
                }
                let value = decode_at(bytes, pos)?;
                items.push((key, value));
            }
            Ok(Cbor::Map(items))
        }
        6 => {
            if arg != 18 {
                return Err(CborError::Unsupported);
            }
            Ok(Cbor::Tag18(Box::new(decode_at(bytes, pos)?)))
        }
        7 => {
            if additional == 22 && arg == 22 {
                Ok(Cbor::Null)
            } else {
                Err(CborError::Unsupported)
            }
        }
        _ => Err(CborError::Unsupported),
    }
}

fn read_arg(bytes: &[u8], pos: &mut usize, additional: u8) -> Result<u64, CborError> {
    match additional {
        n if n < 24 => Ok(u64::from(n)),
        24 => {
            let value = u64::from(*bytes.get(*pos).ok_or(CborError::Truncated)?);
            *pos += 1;
            if value < 24 {
                return Err(CborError::NonCanonical);
            }
            Ok(value)
        }
        25 => {
            let slice = take(bytes, pos, 2)?;
            let value = u64::from(u16::from_be_bytes(slice.try_into().unwrap()));
            if value <= u64::from(u8::MAX) {
                return Err(CborError::NonCanonical);
            }
            Ok(value)
        }
        26 => {
            let slice = take(bytes, pos, 4)?;
            let value = u64::from(u32::from_be_bytes(slice.try_into().unwrap()));
            if value <= u64::from(u16::MAX) {
                return Err(CborError::NonCanonical);
            }
            Ok(value)
        }
        27 => {
            let slice = take(bytes, pos, 8)?;
            let value = u64::from_be_bytes(slice.try_into().unwrap());
            if value <= u64::from(u32::MAX) {
                return Err(CborError::NonCanonical);
            }
            Ok(value)
        }
        _ => Err(CborError::Unsupported),
    }
}

fn take<'a>(bytes: &'a [u8], pos: &mut usize, len: usize) -> Result<&'a [u8], CborError> {
    let end = pos.checked_add(len).ok_or(CborError::Truncated)?;
    if end > bytes.len() {
        return Err(CborError::Truncated);
    }
    let slice = &bytes[*pos..end];
    *pos = end;
    Ok(slice)
}

/// Encode one CBOR value in the shortest definite form.
pub fn encode(value: &Cbor) -> Vec<u8> {
    let mut out = Vec::new();
    encode_into(value, &mut out);
    out
}

fn encode_into(value: &Cbor, out: &mut Vec<u8>) {
    match value {
        Cbor::Uint(n) => encode_head(0, *n, out),
        Cbor::Nint(n) => {
            let arg = (-1i64 - *n) as u64;
            encode_head(1, arg, out);
        }
        Cbor::Bytes(bytes) => {
            encode_head(2, bytes.len() as u64, out);
            out.extend_from_slice(bytes);
        }
        Cbor::Text(text) => {
            encode_head(3, text.len() as u64, out);
            out.extend_from_slice(text.as_bytes());
        }
        Cbor::Array(items) => {
            encode_head(4, items.len() as u64, out);
            for item in items {
                encode_into(item, out);
            }
        }
        Cbor::Map(items) => {
            encode_head(5, items.len() as u64, out);
            for (key, value) in items {
                if *key >= 0 {
                    encode_into(&Cbor::Uint(*key as u64), out);
                } else {
                    encode_into(&Cbor::Nint(*key), out);
                }
                encode_into(value, out);
            }
        }
        Cbor::Tag18(inner) => {
            encode_head(6, 18, out);
            encode_into(inner, out);
        }
        Cbor::Null => out.push(0xf6),
    }
}

fn encode_head(major: u8, arg: u64, out: &mut Vec<u8>) {
    let major = major << 5;
    if arg < 24 {
        out.push(major | arg as u8);
    } else if arg <= u64::from(u8::MAX) {
        out.push(major | 24);
        out.push(arg as u8);
    } else if arg <= u64::from(u16::MAX) {
        out.push(major | 25);
        out.extend_from_slice(&(arg as u16).to_be_bytes());
    } else if arg <= u64::from(u32::MAX) {
        out.push(major | 26);
        out.extend_from_slice(&(arg as u32).to_be_bytes());
    } else {
        out.push(major | 27);
        out.extend_from_slice(&arg.to_be_bytes());
    }
}

/// Look up an integer key in a decoded map.
pub fn map_get(map: &[(i64, Cbor)], key: i64) -> Option<&Cbor> {
    map.iter()
        .find(|(seen, _)| *seen == key)
        .map(|(_, value)| value)
}
