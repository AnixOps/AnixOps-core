//! Control messages (§5.4): which session may carry which type, and the rate
//! budget of one link session.

use mesh_native_core::MonoMs;

pub(crate) const PATH_PROBE: u8 = 0x21;
pub(crate) const PATH_PROBE_ACK: u8 = 0x22;
pub(crate) const ADDR_PING: u8 = 0x27;
pub(crate) const ADDR_PONG: u8 = 0x28;
pub(crate) const SESSION_CLOSE: u8 = 0x70;

/// Messages per second one link session may send.
const RATE: u64 = 200;
/// Messages it may send at once.
const BURST: u64 = 400;
/// The budget is kept in thousandths of a message.
const COST: u64 = 1_000;

/// The "session" column of the §5.4 table.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Scope {
    /// Hop by hop: never accepted from a forwarding frame.
    Link,
    EndToEnd,
    /// Handled by the session manager itself.
    Session,
}

/// `None` for reserved types, which are dropped.
pub(crate) fn scope(msg_type: u8) -> Option<Scope> {
    match msg_type {
        0x01 | 0x02 | 0x10..=0x12 | 0x25 | 0x26 | 0x40..=0x42 | 0x50 | 0x51 | 0x60..=0x65 => {
            Some(Scope::Link)
        }
        PATH_PROBE | PATH_PROBE_ACK | 0x30 => Some(Scope::EndToEnd),
        ADDR_PING | ADDR_PONG | SESSION_CLOSE => Some(Scope::Session),
        _ => None,
    }
}

/// A token bucket that starts full.
pub(crate) struct Budget {
    left: u64,
    at: MonoMs,
}

impl Default for Budget {
    fn default() -> Self {
        Self {
            left: BURST * COST,
            at: MonoMs::default(),
        }
    }
}

impl Budget {
    /// Charges one message.
    pub fn admit(&mut self, now: MonoMs) -> bool {
        let refill = now.0.saturating_sub(self.at.0).saturating_mul(RATE);
        self.left = self.left.saturating_add(refill).min(BURST * COST);
        self.at = self.at.max(now);
        let Some(left) = self.left.checked_sub(COST) else {
            return false;
        };
        self.left = left;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_listed_types_have_a_session() {
        let listed = (0..=u8::MAX).filter(|&kind| scope(kind).is_some()).count();
        assert_eq!(listed, 24);
        for reserved in [0x00, 0x20, 0x23, 0x43, 0x66, 0x71, 0xff] {
            assert_eq!(scope(reserved), None);
        }
        assert_eq!(scope(0x21), Some(Scope::EndToEnd));
        assert_eq!(scope(0x65), Some(Scope::Link));
        assert_eq!(scope(SESSION_CLOSE), Some(Scope::Session));
    }

    #[test]
    fn a_budget_allows_a_burst_then_its_rate() {
        let mut budget = Budget::default();
        let now = MonoMs(10);
        assert!((0..400).all(|_| budget.admit(now)));
        assert!(!budget.admit(now));
        assert!(!budget.admit(MonoMs(14)));
        assert!(budget.admit(MonoMs(15)));
        assert!(!budget.admit(MonoMs(15)));
        // An idle hour still holds one burst.
        let later = MonoMs(3_600_000);
        assert!((0..400).all(|_| budget.admit(later)));
        assert!(!budget.admit(later));
    }
}
