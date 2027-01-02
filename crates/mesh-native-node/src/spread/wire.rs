//! The link control messages of §§11.6 and 11.7. Integers are little endian.

pub(crate) const GRAPH_VERSION: u8 = 0x60;
pub(crate) const REV_NOTICE: u8 = 0x61;
pub(crate) const PAGE_REQ: u8 = 0x62;
pub(crate) const PAGE_RESP: u8 = 0x63;
pub(crate) const REV_SYNC: u8 = 0x64;
pub(crate) const PAGE_BUSY: u8 = 0x65;

/// Data bytes of a full PageResp.
pub(crate) const CHUNK: u32 = 960;
/// The manifest hard limit, the largest object there is.
pub(crate) const MAX_OBJECT: u32 = 40_960;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Message<'a> {
    GraphVersion {
        version: u64,
        hash: [u8; 16],
    },
    RevNotice {
        version: u64,
        hash: [u8; 32],
    },
    PageReq {
        hash: [u8; 32],
        offset: u32,
    },
    PageResp {
        hash: [u8; 32],
        offset: u32,
        total: u32,
        data: &'a [u8],
    },
    RevSync {
        top_version: u64,
        top_hash: [u8; 32],
        pend_digest: [u8; 16],
    },
    PageBusy {
        hash: [u8; 32],
        offset: u32,
        retry_after: u16,
    },
}

struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (field, rest) = self.0.split_at_checked(N)?;
        self.0 = rest;
        field.try_into().ok()
    }

    fn u16(&mut self) -> Option<u16> {
        self.take().map(u16::from_le_bytes)
    }

    fn u32(&mut self) -> Option<u32> {
        self.take().map(u32::from_le_bytes)
    }

    fn u64(&mut self) -> Option<u64> {
        self.take().map(u64::from_le_bytes)
    }
}

impl<'a> Message<'a> {
    /// `None` for another type, a wrong length, or a PageResp whose data does
    /// not fit its own `total`.
    pub fn parse(body: &'a [u8]) -> Option<Self> {
        let (&kind, rest) = body.split_first()?;
        let mut fields = Fields(rest);
        let message = match kind {
            GRAPH_VERSION => Self::GraphVersion {
                version: fields.u64()?,
                hash: fields.take()?,
            },
            REV_NOTICE => Self::RevNotice {
                version: fields.u64()?,
                hash: fields.take()?,
            },
            PAGE_REQ => Self::PageReq {
                hash: fields.take()?,
                offset: fields.u32()?,
            },
            PAGE_RESP => return Self::response(fields),
            REV_SYNC => Self::RevSync {
                top_version: fields.u64()?,
                top_hash: fields.take()?,
                pend_digest: fields.take()?,
            },
            PAGE_BUSY => Self::PageBusy {
                hash: fields.take()?,
                offset: fields.u32()?,
                retry_after: fields.u16()?,
            },
            _ => return None,
        };
        fields.0.is_empty().then_some(message)
    }

    fn response(mut fields: Fields<'a>) -> Option<Self> {
        let hash = fields.take()?;
        let offset = fields.u32()?;
        let total = fields.u32()?;
        let data = fields.0;
        let end = u64::from(offset) + data.len() as u64;
        let fits = !data.is_empty()
            && data.len() <= CHUNK as usize
            && total <= MAX_OBJECT
            && end <= u64::from(total);
        fits.then_some(Self::PageResp {
            hash,
            offset,
            total,
            data,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match *self {
            Self::GraphVersion { version, hash } => {
                out.push(GRAPH_VERSION);
                out.extend_from_slice(&version.to_le_bytes());
                out.extend_from_slice(&hash);
            }
            Self::RevNotice { version, hash } => {
                out.push(REV_NOTICE);
                out.extend_from_slice(&version.to_le_bytes());
                out.extend_from_slice(&hash);
            }
            Self::PageReq { hash, offset } => {
                out.push(PAGE_REQ);
                out.extend_from_slice(&hash);
                out.extend_from_slice(&offset.to_le_bytes());
            }
            Self::PageResp {
                hash,
                offset,
                total,
                data,
            } => {
                out.push(PAGE_RESP);
                out.extend_from_slice(&hash);
                out.extend_from_slice(&offset.to_le_bytes());
                out.extend_from_slice(&total.to_le_bytes());
                out.extend_from_slice(data);
            }
            Self::RevSync {
                top_version,
                top_hash,
                pend_digest,
            } => {
                out.push(REV_SYNC);
                out.extend_from_slice(&top_version.to_le_bytes());
                out.extend_from_slice(&top_hash);
                out.extend_from_slice(&pend_digest);
            }
            Self::PageBusy {
                hash,
                offset,
                retry_after,
            } => {
                out.push(PAGE_BUSY);
                out.extend_from_slice(&hash);
                out.extend_from_slice(&offset.to_le_bytes());
                out.extend_from_slice(&retry_after.to_le_bytes());
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VECTORS: &str = include_str!("../../tests/vectors/spread.tsv");

    fn bytes(hex: &str) -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    /// Every `M` row of the independent reference: what parses re-encodes to
    /// the same bytes, and the rest is refused.
    #[test]
    fn messages_match_the_reference_vectors() {
        let mut rows = 0;
        for line in VECTORS.lines().filter(|line| line.starts_with("M\t")) {
            let fields: Vec<&str> = line.split('\t').collect();
            let body = bytes(fields[3]);
            let parsed = Message::parse(&body);
            assert_eq!(parsed.is_some(), fields[2] == "accept", "{}", fields[1]);
            if let Some(message) = parsed {
                assert_eq!(message.encode(), body, "{}", fields[1]);
            }
            rows += 1;
        }
        assert!(rows > 15);
    }
}
