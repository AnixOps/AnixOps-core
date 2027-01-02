//! Port prediction for NATs that change the port per destination (§8.6).

use std::net::SocketAddr;

use super::candidate_set::{Candidate, CandidateKind};

/// The largest step that still counts as a pattern.
const MAX_STEP: i32 = 16;

/// Up to `limit` ports after `latest`, in the direction and by the step of
/// `previous` to `latest`. Empty unless `0 < |d| <= 16`.
pub fn predict_ports(previous: u16, latest: u16, limit: usize) -> Vec<u16> {
    let step = i32::from(latest) - i32::from(previous);
    if step == 0 || step.abs() > MAX_STEP {
        return Vec::new();
    }
    (1..)
        .map(|n| i32::from(latest) + step * n)
        .map_while(|port| u16::try_from(port).ok().filter(|&port| port != 0))
        .take(limit)
        .collect()
}

/// What to try against a peer whose two reflexive candidates share an IP and
/// differ in port. The publisher lists observations oldest first, so the later
/// one is the latest port. This keeps the sixteen-candidate limit of a set.
pub fn predicted_from_reflexive(candidates: &[Candidate], limit: usize) -> Vec<SocketAddr> {
    let reflexive: Vec<SocketAddr> = candidates
        .iter()
        .filter(|candidate| candidate.kind == CandidateKind::Reflexive)
        .map(|candidate| candidate.address)
        .collect();
    let pair = reflexive.iter().enumerate().find_map(|(at, first)| {
        reflexive[at + 1..]
            .iter()
            .find(|later| later.ip() == first.ip() && later.port() != first.port())
            .map(|later| (*first, *later))
    });
    let Some((previous, latest)) = pair else {
        return Vec::new();
    };
    predict_ports(previous.port(), latest.port(), limit)
        .into_iter()
        .map(|port| SocketAddr::new(latest.ip(), port))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_small_steps_are_followed() {
        assert_eq!(predict_ports(1000, 1002, 3), vec![1004, 1006, 1008]);
        assert_eq!(predict_ports(1002, 1000, 2), vec![998, 996]);
        assert_eq!(predict_ports(1000, 1000, 8), Vec::<u16>::new());
        assert_eq!(predict_ports(1000, 1017, 8), Vec::<u16>::new());
        assert_eq!(predict_ports(65_000, 65_016, 32).len(), 32);
        assert_eq!(predict_ports(65_519, 65_535, 32), Vec::<u16>::new());
    }
}
