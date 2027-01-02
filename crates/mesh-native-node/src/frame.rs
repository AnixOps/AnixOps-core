//! The forwarding frame (§5.2): the `body` of a data packet of `kind = 1`.

/// `fwd_version` of this layout.
const VERSION: u8 = 1;
const HEADER_LEN: usize = 12;
/// Waypoints a source route can name.
const MAX_ROUTE: usize = 6;
/// `ttl` of a frame sent without a source route.
pub(crate) const INITIAL_TTL: u8 = 8;
/// A received `ttl` above this counts as this (§5.2).
const MAX_TTL: u8 = 24;

/// Bytes a frame without a source route adds to its payload.
pub(crate) const OVERHEAD: usize = HEADER_LEN;

/// `ttl` of a frame through `waypoints` of them (§6.2 point 4).
#[cfg(feature = "source-route")]
pub(crate) fn routed_ttl(waypoints: usize) -> u8 {
    let hops = waypoints.saturating_add(1).saturating_mul(3);
    u8::try_from(hops.clamp(8, usize::from(MAX_TTL))).unwrap_or(MAX_TTL)
}

/// Takes one hop off the `ttl` of a frame that is forwarded.
pub(crate) fn lower_ttl(frame: &mut [u8]) {
    if let Some(ttl) = frame.get_mut(1) {
        *ttl = (*ttl).min(MAX_TTL).saturating_sub(1);
    }
}

/// A structurally valid forwarding frame, borrowed from the bytes it came in.
/// Nothing in it is authenticated beyond the link session that carried it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Frame<'a> {
    /// Hops left, never zero.
    pub ttl: u8,
    /// The next waypoint to handle; the route length once all are passed.
    pub route_pos: u8,
    /// The claimed source, unauthenticated.
    pub src_node: u32,
    pub dst_node: u32,
    route: &'a [u8],
    /// A whole end-to-end packet or handshake fragment, its type byte first.
    pub payload: &'a [u8],
}

impl<'a> Frame<'a> {
    /// `None` for anything §5.2 drops without looking at this node: another
    /// version, no hops left, a route that is too long, that repeats a node or
    /// names an end of the path, or a payload type a frame cannot carry.
    pub fn parse(bytes: &'a [u8]) -> Option<Self> {
        let (header, rest) = bytes.split_at_checked(HEADER_LEN)?;
        let &[version, ttl, route_len, route_pos, s0, s1, s2, s3, d0, d1, d2, d3] = header else {
            return None;
        };
        if version != VERSION
            || ttl == 0
            || usize::from(route_len) > MAX_ROUTE
            || route_pos > route_len
        {
            return None;
        }
        let (route, payload) = rest.split_at_checked(usize::from(route_len) * 4)?;
        let frame = Self {
            ttl,
            route_pos,
            src_node: u32::from_le_bytes([s0, s1, s2, s3]),
            dst_node: u32::from_le_bytes([d0, d1, d2, d3]),
            route,
            payload,
        };
        let carried = matches!(payload.first(), Some(1..=4 | 8));
        (carried && frame.route_is_sound()).then_some(frame)
    }

    /// The waypoints, in order.
    pub fn route(&self) -> impl Iterator<Item = u32> + 'a {
        let (ids, _) = self.route.as_chunks::<4>();
        ids.iter().map(|id| u32::from_le_bytes(*id))
    }

    pub fn route_len(&self) -> u8 {
        u8::try_from(self.route.len() / 4).unwrap_or(u8::MAX)
    }

    /// The node this frame is heading for now: the next waypoint, or the
    /// destination.
    pub fn target(&self) -> u32 {
        self.route()
            .nth(usize::from(self.route_pos))
            .unwrap_or(self.dst_node)
    }

    fn route_is_sound(&self) -> bool {
        self.route().enumerate().all(|(at, id)| {
            id != self.src_node
                && id != self.dst_node
                && !self.route().take(at).any(|other| other == id)
        })
    }

    /// A source-routed frame as its originator sends it. At most six
    /// waypoints.
    #[cfg(feature = "source-route")]
    pub(crate) fn encode_routed(
        src_node: u32,
        dst_node: u32,
        via: &[u32],
        payload: &[u8],
    ) -> Vec<u8> {
        let route_len = u8::try_from(via.len()).unwrap_or(u8::MAX);
        let mut frame = Vec::with_capacity(HEADER_LEN + via.len() * 4 + payload.len());
        frame.extend_from_slice(&[VERSION, routed_ttl(via.len()), route_len, 0]);
        frame.extend_from_slice(&src_node.to_le_bytes());
        frame.extend_from_slice(&dst_node.to_le_bytes());
        for waypoint in via {
            frame.extend_from_slice(&waypoint.to_le_bytes());
        }
        frame.extend_from_slice(payload);
        frame
    }

    /// A frame without a source route, as its source sends it.
    pub(crate) fn encode(src_node: u32, dst_node: u32, payload: &[u8]) -> Vec<u8> {
        let mut frame = Vec::with_capacity(HEADER_LEN + payload.len());
        frame.extend_from_slice(&[VERSION, INITIAL_TTL, 0, 0]);
        frame.extend_from_slice(&src_node.to_le_bytes());
        frame.extend_from_slice(&dst_node.to_le_bytes());
        frame.extend_from_slice(payload);
        frame
    }
}

#[cfg(test)]
mod tests {
    use super::lower_ttl;

    #[test]
    fn a_large_ttl_is_cut_before_it_is_lowered() {
        for (received, sent) in [(2, 1), (24, 23), (25, 23), (u8::MAX, 23)] {
            let mut frame = [1, received];
            lower_ttl(&mut frame);
            assert_eq!(frame[1], sent);
        }
    }
}
