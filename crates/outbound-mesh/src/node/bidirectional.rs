//! 双向路径的途经点数据面接线，见协议 §17.2.9。
//!
//! 种类 5：中间途经点只转发 A–W 密文；末端 W 用与 A 的会话以 `mesh-bidir-v1`
//! 解密，核对登记与授权后转换，再以自身为发送节点发出普通 Data，不经自定义
//! 路径匹配。回程：来自 B 的 Data 在本地交付前查转换表，命中则还原后以种类 7
//! 送回 A。种类 7、8 由发起端处理；种类 6 见 `probe`，网关取样（明文种类 9）见 `sample`。

mod probe;
mod sample;

use super::*;
use crate::bidir_wire::{self, ErrorCode, Forward, Plain};
use crate::config::SecurityMode;
use crate::secure::aad;
use crate::waypoint::dataplane::{classify, Reason};
use crate::waypoint::nat::packet as nat_packet;
use crate::waypoint::nat::{translate_forward, translate_return_within, Ingress, Reject, Returned};
use crate::waypoint::Capability;
use crate::wire::header::{LATENCY_FIRST_MAX_COUNTER, MAX_FORWARD_COUNTER};

/// 限速键中的种类 8 错误前缀与超限反馈，与路径错误的代码互不冲突。
const REPORT_KEY: u8 = 0x10;
const MTU_KEY: u8 = 0x20;

impl Node {
    /// 按原因累计的双向丢弃数。
    #[cfg(test)]
    pub(crate) fn bidirectional_drops(&self, reason: Reason) -> u64 {
        self.waypoint_authority().counters.get(reason)
    }

    fn bidirectional_drop(&self, reason: Reason) {
        self.waypoint_authority().counters.count(reason);
    }

    /// 本机仍满足 §17.2.4 字段 4 的全部条件：安全模式、完整节点、中转与途经点
    /// 开关均开启，且已开启双向途经点。线上能力位另行控制，此处不读它。
    fn bidirectional_serving(&self) -> bool {
        self.settings.security == SecurityMode::ForwardSecrecy
            && self.relays_waypoints()
            && !self.withdrawn
            && self.waypoint_authority().config.enabled
    }

    fn confirmed_bidirectional(&self, id: u32) -> bool {
        self.paths.capability(id) == Capability::Supported && self.paths.supports_bidirectional(id)
    }

    fn local_address(&self, ipv6: bool) -> Option<IpAddr> {
        self.settings
            .local_addresses()
            .into_iter()
            .find(|address| address.is_ipv6() == ipv6)
    }

    /// 类型 40 种类 5，外层已解密、`header.to` 是本节点。
    pub(super) fn bidirectional_forward(
        &mut self,
        header: &NodeHeader,
        payload: &[u8],
        now: Instant,
    ) {
        let Some(forward) = bidir_wire::decode_forward(payload) else {
            return self.bidirectional_drop(Reason::Malformed);
        };
        let local = self.local.id;
        if !self.bidirectional_serving() {
            return self.bidirectional_drop(Reason::Disabled);
        }
        if forward.origin == local
            || forward.destination == local
            || forward.remaining.contains(&local)
        {
            return self.bidirectional_drop(Reason::Malformed);
        }
        let from = header.from;
        // 第一段来自 A，其后各段来自已确认支持双向的途经点。
        if from != forward.origin && !self.confirmed_bidirectional(from) {
            let facts = facts!(self);
            self.paths.want_capability(from, from, &facts);
            return self.bidirectional_drop(Reason::Origin);
        }
        if header.forward_counter > MAX_FORWARD_COUNTER {
            return self.bidirectional_drop(Reason::Route);
        }
        match forward.remaining.split_first() {
            Some((&next, rest)) => self.relay_bidirectional(header, &forward, next, rest, now),
            None => self.terminate_bidirectional(header, &forward, now),
        }
    }

    /// 中间途经点：密文原样转给下一途经点，失败只计数，不回任何错误。
    fn relay_bidirectional(
        &mut self,
        header: &NodeHeader,
        forward: &Forward<'_>,
        next: u32,
        rest: &[u32],
        now: Instant,
    ) {
        if !self.confirmed_bidirectional(next) {
            let facts = facts!(self);
            self.paths.want_capability(next, header.from, &facts);
            return self.bidirectional_drop(Reason::Route);
        }
        if self.next_hop_conn(next, false).is_none() {
            return self.bidirectional_drop(Reason::Route);
        }
        let counter = header.forward_counter + 1;
        self.send_waypoint(
            waypoint::Next {
                to: next,
                forward_counter: counter,
                latency_first: header.has(flags::LATENCY_FIRST)
                    && counter <= LATENCY_FIRST_MAX_COUNTER,
                payload: bidir_wire::encode_forward(
                    forward.origin,
                    forward.destination,
                    rest,
                    forward.sealed,
                ),
            },
            now,
        );
    }

    /// 按 A 的会话解开内层；偏好直连会话，另一会话兜底。失败只计入内层丢弃，不计入会话拆除计数。
    fn open_bidirectional(&mut self, origin: u32, sealed: &[u8]) -> Option<(Vec<u8>, [u8; LEN])> {
        let order = if self.is_neighbour(origin) {
            [Namespace::Direct, Namespace::Relay]
        } else {
            [Namespace::Relay, Namespace::Direct]
        };
        let mut dropped = false;
        for namespace in order {
            let key = SessionKey {
                namespace,
                network: self.local.network_name.clone(),
                peer_id: origin,
            };
            let Some(session) = self.sessions.get_mut(&key) else {
                continue;
            };
            if namespace == Namespace::Direct && session.connections() == 0 {
                continue;
            }
            let mut body = sealed.to_vec();
            match session
                .receiver
                .open_uncounted_aad(&mut body, aad::BIDIRECTIONAL_PURPOSE)
            {
                Ok(()) => return Some((body, session.peer_static())),
                // 内层失败不计入会话的失败拆除计数：中间途经点能伪造内层密文，
                // 计入会让它拆除 A–W 会话（裁定 W4）。每个包只记一次内层丢弃。
                Err(_) if dropped => {}
                Err(_) => {
                    session.receiver.count_inner_drop();
                    dropped = true;
                }
            }
        }
        None
    }

    /// 末端途经点 W：解密、核对登记、转换，再向 B 发普通 Data。
    fn terminate_bidirectional(
        &mut self,
        header: &NodeHeader,
        forward: &Forward<'_>,
        now: Instant,
    ) {
        let local = self.local.id;
        let (origin, destination) = (forward.origin, forward.destination);
        let Some((body, identity)) = self.open_bidirectional(origin, forward.sealed) else {
            return self.bidirectional_drop(Reason::Session);
        };
        let Some((plain, ip)) = Plain::decode(&body) else {
            return self.bidirectional_drop(Reason::Malformed);
        };
        if (plain.origin, plain.waypoint, plain.destination) != (origin, local, destination) {
            return self.bidirectional_drop(Reason::Malformed);
        }
        let lease = self
            .waypoint_authority()
            .leases
            .lookup(plain.registration, now);
        let bound = self.peer_static(destination);
        let valid = lease.is_some_and(|lease| {
            lease.owner == identity
                && lease.request.final_peer_id == destination
                && lease.destination.is_some()
                && lease.destination == bound
        });
        if !valid {
            return self.bidirectional_drop(Reason::Registration);
        }
        if plain.kind == bidir_wire::PLAIN_SAMPLE {
            // 诊断取样失败只计数，不发种类 8、不触发业务回落。
            return self.terminate_sample(header, &plain, ip, identity, now);
        }
        if self.next_hop_conn(destination, false).is_none() {
            self.bidirectional_drop(Reason::Route);
            return self.report_bidirectional(&plain, ErrorCode::Unavailable, None, now);
        }
        let Some(address) = self.local_address(ip.first().is_some_and(|byte| byte >> 4 == 6))
        else {
            return self.bidirectional_drop(Reason::Scope);
        };
        let flow = nat_packet::parse(ip).ok().map(|parsed| parsed.flow);
        let mut ip = ip.to_vec();
        let ingress = Ingress {
            sender: identity,
            initiator: origin,
            registration: plain.registration,
            local: address,
        };
        let result = {
            let mut guard = self.waypoint_authority();
            let authority = &mut *guard;
            let owns = |source| self.routes.owns_source(PeerId(origin), source);
            let result = translate_forward(
                &mut authority.nat,
                &authority.leases,
                ingress,
                owns,
                &mut ip,
                now,
            );
            if let Err(reject) = result {
                authority.counters.count(classify(reject).0);
            }
            result
        };
        match result {
            Ok(()) => {
                self.originate_data(destination, &ip, header.forward_counter + 1, now);
            }
            Err(reject) => {
                if let Some(code) = classify(reject).1 {
                    self.report_bidirectional(&plain, code, flow.as_ref(), now);
                }
            }
        }
    }

    /// 种类 8，只发给已核实的发起方，限速与路径错误共用。
    fn report_bidirectional(
        &mut self,
        plain: &Plain,
        code: ErrorCode,
        flow: Option<&nat_packet::Flow>,
        now: Instant,
    ) {
        self.send_path_error(
            plain.origin,
            plain.destination,
            plain.registration,
            code,
            flow,
            now,
        );
    }

    fn send_path_error(
        &mut self,
        origin: u32,
        destination: u32,
        registration: u64,
        code: ErrorCode,
        flow: Option<&nat_packet::Flow>,
        now: Instant,
    ) -> bool {
        let key = (origin, REPORT_KEY | code as u8, destination);
        if !self.paths.allow_error(key, now) {
            return false;
        }
        let payload = bidir_wire::encode_error(origin, destination, registration, code, flow);
        payload.is_some_and(|payload| self.originate(origin, packet_type::WAYPOINT, &payload, now))
    }

    /// 登记被已认证的撤销或配置替换清除时，向仍有有效会话的 A 尽力送出种类 8
    /// 代码 1（协议 §17.2.9）。按路径错误限速，失败只计数，租约照常结束。
    pub(super) fn notify_registration_lost(
        &mut self,
        origin: u32,
        destination: u32,
        registration: u64,
        now: Instant,
    ) {
        let sent = self.send_path_error(
            origin,
            destination,
            registration,
            ErrorCode::Denied,
            None,
            now,
        );
        if !sent {
            self.bidirectional_drop(Reason::Revoked);
        }
    }

    /// 配置替换清除的登记：找到仍持有该身份会话的成员并通知。
    pub(super) fn notify_lost_registrations(&mut self, now: Instant) {
        let lost = std::mem::take(&mut self.waypoint_authority().lost);
        for item in lost {
            let origin = self
                .sync
                .infos()
                .map(|info| info.peer_id)
                .find(|&peer| self.authenticated_static_key(peer) == Some(item.owner));
            match origin {
                Some(origin) => {
                    self.notify_registration_lost(origin, item.destination, item.id, now)
                }
                None => self.bidirectional_drop(Reason::Revoked),
            }
        }
    }

    /// W 以自身为发送节点向 B 发普通 Data，继承去程累计的转发计数，
    /// 不再匹配自定义路径（§17.2.9）。
    fn originate_data(&mut self, to: u32, ip: &[u8], counter: u8, now: Instant) -> bool {
        let latency_first = self.settings.route_policy == RoutePolicy::Latency
            && counter <= LATENCY_FIRST_MAX_COUNTER;
        let Some(conn) = self.next_hop_conn(to, latency_first) else {
            self.counters.unroutable += 1;
            return false;
        };
        let Some(next_hop) = self.conns.get(&conn).and_then(|state| state.peer) else {
            return false;
        };
        let from = self.local.id;
        let secure = self.settings.security == SecurityMode::ForwardSecrecy;
        let mut crypto = self.crypto();
        let sealed = link::seal(&mut crypto, from, to, next_hop, packet_type::DATA, ip, now);
        match sealed {
            Ok(mut packet) => {
                packet[10] = counter;
                if latency_first {
                    packet[9] |= flags::LATENCY_FIRST;
                }
                self.actions.push_back(Action::Send { conn, packet });
                true
            }
            Err(Dropped::NoSession | Dropped::SessionEnded) if secure && next_hop != to => {
                self.queue_for_relay(to, packet_type::DATA, ip, now)
            }
            Err(_) => {
                self.counters.unroutable += 1;
                false
            }
        }
    }

    /// 来自 B 的 Data 在本地交付前查转换表。返回 `true` 表示已处理（含丢弃），
    /// `false` 表示不是转换回包，按普通 Data 继续。
    pub(super) fn bidirectional_return(
        &mut self,
        from: u32,
        packet: &mut [u8],
        now: Instant,
    ) -> bool {
        if self.settings.security != SecurityMode::ForwardSecrecy {
            return false;
        }
        {
            let authority = self.waypoint_authority();
            if authority.nat.is_empty() && authority.nat.retired_len() == 0 {
                return false;
            }
        }
        let Some(local) = self.local_address(packet.first().is_some_and(|byte| byte >> 4 == 6))
        else {
            return false;
        };
        let Some(sender) = self.authenticated_static_key(from) else {
            return false;
        };
        let result = {
            let mut guard = self.waypoint_authority();
            let authority = &mut *guard;
            translate_return_within(
                &mut authority.nat,
                &authority.leases,
                sender,
                local,
                packet,
                bidir_wire::MAX_RETURN_IP,
                now,
            )
        };
        match result {
            Err(Reject::NoMapping | Reject::Unsupported(_) | Reject::Family) => false,
            Err(Reject::TooBig(initiator)) => {
                self.bidirectional_drop(Reason::Mtu);
                self.return_too_big(from, initiator, local, packet, now);
                true
            }
            Err(reject) => {
                self.bidirectional_drop(classify(reject).0);
                true
            }
            Ok(returned) => {
                self.send_return(from, returned, packet, now);
                true
            }
        }
    }

    /// 种类 7：发起方的身份须仍是建立映射时的成员，否则丢弃。
    fn send_return(&mut self, destination: u32, returned: Returned, ip: &[u8], now: Instant) {
        if self.authenticated_static_key(returned.initiator) != Some(returned.member) {
            return self.bidirectional_drop(Reason::Registration);
        }
        let Some(payload) =
            bidir_wire::encode_return(returned.initiator, destination, returned.registration, ip)
        else {
            return self.bidirectional_drop(Reason::Malformed);
        };
        if !self.originate(returned.initiator, packet_type::WAYPOINT, &payload, now) {
            self.bidirectional_drop(Reason::Route);
        }
    }

    /// 回程超限：MTU 1360，错误源为 W 的同族虚拟地址，引用收到的回包，
    /// 以普通 Data 发回 B，不封装给 A。
    fn return_too_big(
        &mut self,
        from: u32,
        initiator: u32,
        local: IpAddr,
        packet: &[u8],
        now: Instant,
    ) {
        let key = (initiator, MTU_KEY, self.local.id);
        if !self.paths.allow_error(key, now) {
            return;
        }
        if let Some(error) = bidir_wire::too_big(packet, local, bidir_wire::RETURN_MTU) {
            self.originate(from, packet_type::DATA, &error, now);
        }
    }
}
