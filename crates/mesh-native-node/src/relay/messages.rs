//! RelayReserve, RelayReserveAck and RelayBusy (§§5.4, 9.2 and 9.3), all
//! little-endian (§0.5).

pub(super) const RELAY_RESERVE: u8 = 0x40;
pub(super) const RELAY_RESERVE_ACK: u8 = 0x41;
/// The spec gives it no payload: the type byte alone.
pub(super) const RELAY_BUSY: u8 = 0x42;

pub(super) const ACCEPTED: u8 = 0;
pub(super) const REFUSED: u8 = 1;
pub(super) const NO_RESOURCES: u8 = 2;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Reserve {
    pub ttl_s: u32,
    /// 0 asks for the relay's default.
    pub max_rate_kbps: u32,
}

impl Reserve {
    pub fn encode(self) -> [u8; 9] {
        let [t0, t1, t2, t3] = self.ttl_s.to_le_bytes();
        let [r0, r1, r2, r3] = self.max_rate_kbps.to_le_bytes();
        [RELAY_RESERVE, t0, t1, t2, t3, r0, r1, r2, r3]
    }

    /// `None` for any other length or type.
    pub fn parse(body: &[u8]) -> Option<Self> {
        let &[RELAY_RESERVE, t0, t1, t2, t3, r0, r1, r2, r3] = body else {
            return None;
        };
        Some(Self {
            ttl_s: u32::from_le_bytes([t0, t1, t2, t3]),
            max_rate_kbps: u32::from_le_bytes([r0, r1, r2, r3]),
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Ack {
    pub status: u8,
    pub ttl_s: u32,
    pub rate_kbps: u32,
}

impl Ack {
    pub fn refusal(status: u8) -> Self {
        Self {
            status,
            ttl_s: 0,
            rate_kbps: 0,
        }
    }

    pub fn encode(self) -> [u8; 10] {
        let [t0, t1, t2, t3] = self.ttl_s.to_le_bytes();
        let [r0, r1, r2, r3] = self.rate_kbps.to_le_bytes();
        let status = self.status;
        [RELAY_RESERVE_ACK, status, t0, t1, t2, t3, r0, r1, r2, r3]
    }

    pub fn parse(body: &[u8]) -> Option<Self> {
        let &[RELAY_RESERVE_ACK, status, t0, t1, t2, t3, r0, r1, r2, r3] = body else {
            return None;
        };
        (status <= NO_RESOURCES).then(|| Self {
            status,
            ttl_s: u32::from_le_bytes([t0, t1, t2, t3]),
            rate_kbps: u32::from_le_bytes([r0, r1, r2, r3]),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_have_the_layout_of_the_spec() {
        let reserve = Reserve {
            ttl_s: 600,
            max_rate_kbps: 16_000,
        };
        assert_eq!(reserve.encode(), [0x40, 0x58, 2, 0, 0, 0x80, 0x3e, 0, 0]);
        assert_eq!(Reserve::parse(&reserve.encode()), Some(reserve));
        let ack = Ack {
            status: ACCEPTED,
            ttl_s: 600,
            rate_kbps: 16_000,
        };
        let wire = [0x41, 0, 0x58, 2, 0, 0, 0x80, 0x3e, 0, 0];
        assert_eq!(ack.encode(), wire);
        assert_eq!(Ack::parse(&wire), Some(ack));
        assert_eq!(Reserve::parse(&reserve.encode()[..8]), None);
        assert_eq!(Ack::parse(&Ack::refusal(3).encode()), None);
    }
}
