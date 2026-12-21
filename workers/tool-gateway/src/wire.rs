//! The few parts of the DNS wire format the gateway needs.
//!
//! Answers are relayed as received. The gateway only reads the question and the
//! A/AAAA records, so it never has to follow compression pointers.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const HEADER: usize = 12;
const CLASS_IN: u16 = 1;
pub const TYPE_A: u16 = 1;
pub const TYPE_AAAA: u16 = 28;

pub const FORMERR: u8 = 1;
pub const SERVFAIL: u8 = 2;
pub const REFUSED: u8 = 5;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Query {
    pub id: u16,
    pub name: String,
    pub record_type: u16,
}

fn u16_at(message: &[u8], offset: usize) -> Option<u16> {
    let bytes = message.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_be_bytes(bytes.try_into().ok()?))
}

/// Reads one uncompressed name. Only hostname characters are accepted, so a
/// label can never contain a dot that would change its meaning as text.
fn read_name(message: &[u8], mut offset: usize) -> Option<(String, usize)> {
    let mut name = String::new();
    loop {
        let length = usize::from(*message.get(offset)?);
        offset += 1;
        if length == 0 {
            return (!name.is_empty()).then_some((name, offset));
        }
        if length > 63 {
            return None;
        }
        let label = message.get(offset..offset + length)?;
        if !label
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return None;
        }
        if !name.is_empty() {
            name.push('.');
        }
        name.extend(
            label
                .iter()
                .map(|byte| char::from(byte.to_ascii_lowercase())),
        );
        if name.len() > 253 {
            return None;
        }
        offset += length;
    }
}

fn skip_name(message: &[u8], mut offset: usize) -> Option<usize> {
    loop {
        let length = *message.get(offset)?;
        match length {
            0 => return Some(offset + 1),
            1..=63 => offset += 1 + usize::from(length),
            0xc0..=0xff => return Some(offset + 2),
            _ => return None,
        }
    }
}

/// Parses a standard query with exactly one IN question.
pub fn parse_query(message: &[u8]) -> Option<Query> {
    let flags = u16_at(message, 2)?;
    let is_standard_query = flags & 0xf800 == 0;
    if !is_standard_query || u16_at(message, 4)? != 1 {
        return None;
    }
    let (name, end) = read_name(message, HEADER)?;
    let record_type = u16_at(message, end)?;
    if u16_at(message, end + 2)? != CLASS_IN {
        return None;
    }
    Some(Query {
        id: u16_at(message, 0)?,
        name,
        record_type,
    })
}

/// Builds a fresh recursive query, so nothing else the tool sent is forwarded.
pub fn build_query(id: u16, name: &str, record_type: u16) -> Option<Vec<u8>> {
    let mut message = Vec::with_capacity(HEADER + name.len() + 6);
    message.extend(id.to_be_bytes());
    message.extend([0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.') {
        let length = u8::try_from(label.len())
            .ok()
            .filter(|n| (1..=63).contains(n))?;
        message.push(length);
        message.extend(label.as_bytes());
    }
    message.push(0);
    message.extend(record_type.to_be_bytes());
    message.extend(CLASS_IN.to_be_bytes());
    Some(message)
}

/// True when `message` is a response to exactly `query`.
pub fn answers(message: &[u8], query: &Query) -> bool {
    let is_response = u16_at(message, 2).is_some_and(|flags| flags & 0xf800 == 0x8000);
    let Some((name, end)) = read_name(message, HEADER) else {
        return false;
    };
    is_response
        && u16_at(message, 0) == Some(query.id)
        && u16_at(message, 4) == Some(1)
        && name == query.name
        && u16_at(message, end) == Some(query.record_type)
        && u16_at(message, end + 2) == Some(CLASS_IN)
}

pub fn is_truncated(message: &[u8]) -> bool {
    message.get(2).is_some_and(|byte| byte & 0x02 != 0)
}

pub fn response_code(message: &[u8]) -> Option<u8> {
    message.get(3).map(|byte| byte & 0x0f)
}

pub fn set_id(message: &mut [u8], id: u16) {
    if let Some(bytes) = message.get_mut(0..2) {
        bytes.copy_from_slice(&id.to_be_bytes());
    }
}

/// Every A and AAAA value in the answer section; None when it is malformed.
pub fn addresses(message: &[u8]) -> Option<Vec<IpAddr>> {
    let mut offset = HEADER;
    for _ in 0..u16_at(message, 4)? {
        offset = skip_name(message, offset)? + 4;
    }
    let mut found = Vec::new();
    for _ in 0..u16_at(message, 6)? {
        offset = skip_name(message, offset)?;
        let record_type = u16_at(message, offset)?;
        let length = usize::from(u16_at(message, offset + 8)?);
        let data = message.get(offset + 10..offset + 10 + length)?;
        match record_type {
            TYPE_A => found.push(IpAddr::from(Ipv4Addr::from(
                <[u8; 4]>::try_from(data).ok()?,
            ))),
            TYPE_AAAA => found.push(IpAddr::from(Ipv6Addr::from(
                <[u8; 16]>::try_from(data).ok()?,
            ))),
            _ => {}
        }
        offset += 10 + length;
    }
    Some(found)
}

/// An empty response to `query` carrying only a response code.
pub fn error_response(query: &[u8], code: u8) -> Option<Vec<u8>> {
    let question = parse_query(query)
        .and_then(|parsed| build_query(parsed.id, &parsed.name, parsed.record_type));
    let mut message = match question {
        Some(message) => message,
        None => {
            let mut header = query.get(0..2)?.to_vec();
            header.resize(HEADER, 0);
            header
        }
    };
    if let Some(flags) = message.get_mut(2..4) {
        flags.copy_from_slice(&[0x81, 0x80 | (code & 0x0f)]);
    }
    Some(message)
}

/// Tells a UDP client to repeat the question over TCP.
pub fn truncated_response(query: &[u8]) -> Option<Vec<u8>> {
    let mut message = error_response(query, 0)?;
    if let Some(byte) = message.get_mut(2) {
        *byte |= 0x02;
    }
    Some(message)
}

pub fn type_name(record_type: u16) -> String {
    let known = match record_type {
        TYPE_A => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        15 => "MX",
        16 => "TXT",
        TYPE_AAAA => "AAAA",
        257 => "CAA",
        other => return format!("TYPE{other}"),
    };
    known.to_owned()
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// Answers `query` with one record per address, compressed like real servers.
    pub fn answer(query: &[u8], ips: &[IpAddr]) -> Vec<u8> {
        let mut message = error_response(query, 0).unwrap();
        message[7] = u8::try_from(ips.len()).unwrap();
        for ip in ips {
            message.extend([0xc0, 0x0c]);
            let (kind, data) = match ip {
                IpAddr::V4(v4) => (TYPE_A, v4.octets().to_vec()),
                IpAddr::V6(v6) => (TYPE_AAAA, v6.octets().to_vec()),
            };
            message.extend(kind.to_be_bytes());
            message.extend([0, 1, 0, 0, 0, 60]);
            message.extend(u16::try_from(data.len()).unwrap().to_be_bytes());
            message.extend(data);
        }
        message
    }

    #[test]
    fn a_query_round_trips_and_is_lowercased() {
        let message = build_query(7, "App.Example.test", TYPE_A).unwrap();
        let query = parse_query(&message).unwrap();
        assert_eq!(query.name, "app.example.test");
        assert_eq!((query.id, query.record_type), (7, TYPE_A));
    }

    #[test]
    fn labels_that_could_change_meaning_are_rejected() {
        let mut message = build_query(7, "a-b.example.test", TYPE_A).unwrap();
        message[14] = b'.';
        assert_eq!(parse_query(&message), None);
        assert_eq!(build_query(1, "a..b", TYPE_A), None);
    }

    #[test]
    fn a_response_must_match_id_name_and_type() {
        let message = build_query(7, "app.example.test", TYPE_A).unwrap();
        let query = parse_query(&message).unwrap();
        let ips = ["203.0.113.9".parse().unwrap()];
        let response = answer(&message, &ips);
        assert!(answers(&response, &query));
        assert_eq!(addresses(&response).unwrap(), ips);
        assert!(!answers(&message, &query), "a query is not a response");
        for other in [
            Query {
                id: 8,
                ..query.clone()
            },
            Query {
                name: "x.example.test".into(),
                ..query.clone()
            },
            Query {
                record_type: TYPE_AAAA,
                ..query.clone()
            },
        ] {
            assert!(!answers(&response, &other));
        }
    }

    #[test]
    fn damaged_messages_never_panic() {
        let message = build_query(7, "app.example.test", TYPE_A).unwrap();
        let response = answer(&message, &["2001:db8::1".parse().unwrap()]);
        let query = parse_query(&message).unwrap();
        for length in 0..response.len() {
            for flip in [0x00, 0x40, 0xc0, 0xff] {
                let mut damaged = response[..length].to_vec();
                if let Some(last) = damaged.last_mut() {
                    *last ^= flip;
                }
                let _ = parse_query(&damaged);
                let _ = addresses(&damaged);
                let _ = answers(&damaged, &query);
                let _ = error_response(&damaged, REFUSED);
                let _ = truncated_response(&damaged);
            }
        }
    }
}
