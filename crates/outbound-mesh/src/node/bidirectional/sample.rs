//! 网关取样（N=G，明文种类 9），见协议 §17.2.9「网关取样」与 §14.1。
//!
//! 发起端 A 保留原探测目的选出的途经点与登记，构造独立的小型 ICMP Echo 请求；
//! 末端 W 核对登记、授权与 Echo 的各项约束后只向 B 的虚拟地址发这一个请求，
//! 并用诊断映射（与业务映射共用配额，3 秒、一次有效回复）接收回显，经种类 7 返还。
//! 失败只计数，不发种类 8，也不触发业务回落。

use ring::rand::{SecureRandom, SystemRandom};

use super::*;
use crate::bidir_probe::SampleState;
use crate::bidir_wire::EchoRequest;
use crate::node::bidir::BidirRoute;
use crate::waypoint::nat::Origin;
use crate::waypoint::registration::Target;

impl Node {
    /// 末端 W：处理明文种类 9。`body` 是明文头之后的字节（原探测目的地址加 Echo 请求）。
    /// 调用方已核实登记有效、所有者与目的身份一致。
    pub(super) fn terminate_sample(
        &mut self,
        header: &NodeHeader,
        plain: &Plain,
        body: &[u8],
        identity: [u8; LEN],
        now: Instant,
    ) {
        let (origin, destination) = (plain.origin, plain.destination);
        let lease = self
            .waypoint_authority()
            .leases
            .lookup(plain.registration, now);
        let Some(lease) = lease else {
            return self.bidirectional_drop(Reason::Registration);
        };
        let (Target::Peer(target) | Target::Subnet(target)) = lease.request.target;
        let ipv6 = target.is_ipv6();
        let Some((probe_destination, echo)) = bidir_wire::decode_sample_body(body, ipv6) else {
            return self.bidirectional_drop(Reason::Sample);
        };
        let Some(request) = bidir_wire::parse_echo_request(echo) else {
            return self.bidirectional_drop(Reason::Sample);
        };
        // 原探测目的地址须与登记的目标一致；Echo 的目的恰是 B 的同族虚拟地址，
        // 源仍须归属于 A。
        let gateway = self
            .routes
            .peer(PeerId(destination))
            .and_then(|peer| peer.addresses.iter().copied().find(|a| a.is_ipv6() == ipv6));
        if probe_destination != target
            || Some(request.destination) != gateway
            || request.source.is_ipv6() != ipv6
            || !self.routes.owns_source(PeerId(origin), request.source)
        {
            return self.bidirectional_drop(Reason::Scope);
        }
        let (Some(peer), Some(address)) = (lease.destination, self.local_address(ipv6)) else {
            return self.bidirectional_drop(Reason::Scope);
        };
        if self.next_hop_conn(destination, false).is_none() {
            return self.bidirectional_drop(Reason::Route);
        }
        let entry = Origin {
            initiator: origin,
            registration: plain.registration,
            member: identity,
            peer,
        };
        let mut packet = echo.to_vec();
        let result = self.waypoint_authority().nat.forward_sample(
            &mut packet,
            &request,
            entry,
            address,
            now,
        );
        match result {
            Ok(()) => {
                self.originate_data(destination, &packet, header.forward_counter + 1, now);
            }
            Err(reject) => self.bidirectional_drop(classify(reject).0),
        }
    }

    /// 发起端 A：经 `route` 的末端 W 向 B 的虚拟地址发一次取样 Echo。`probe_destination`
    /// 是原探测的目的地址，对应已生效的登记。返回取样编号；登记未生效、没有会话、
    /// 超限或表满时返回 `None`（该跳缺测）。
    pub fn start_gateway_sample(
        &mut self,
        route: &BidirRoute,
        probe_destination: IpAddr,
        now: Instant,
    ) -> Option<u64> {
        let (&first, &waypoint) = (route.waypoints.first()?, route.waypoints.last()?);
        let remaining = route.waypoints.len() - 1;
        let local = self.local.id;
        let ipv6 = probe_destination.is_ipv6();
        if self.settings.security != SecurityMode::ForwardSecrecy
            || remaining > waypoint::MAX_REMAINING
            || route.waypoints.iter().enumerate().any(|(at, id)| {
                *id == local || *id == route.destination || route.waypoints[..at].contains(id)
            })
        {
            return None;
        }
        let target = if self.is_member_address(probe_destination) {
            Target::Peer(probe_destination)
        } else {
            Target::Subnet(probe_destination)
        };
        let registration = self.bidir_registration(target, waypoint, route.destination, now)?;
        let gateway = self
            .routes
            .peer(PeerId(route.destination))
            .and_then(|peer| peer.addresses.iter().copied().find(|a| a.is_ipv6() == ipv6))?;
        let source = self.local_address(ipv6)?;
        let mut random = [0u8; 12];
        SystemRandom::new().fill(&mut random).ok()?;
        let request = EchoRequest {
            source,
            destination: gateway,
            ident: u16::from_le_bytes([random[0], random[1]]),
            seq: u16::from_le_bytes([random[2], random[3]]),
            payload: random[4..].try_into().ok()?,
        };
        let echo = bidir_wire::build_echo_request(&request)?;
        if echo.len() > bidir_wire::max_sample_echo(remaining, ipv6)? {
            return None;
        }
        let (key, _) = self.bidir_session(waypoint)?;
        let plain = Plain {
            kind: bidir_wire::PLAIN_SAMPLE,
            origin: local,
            waypoint,
            destination: route.destination,
            registration,
        };
        let mut sealed = plain.encode(&bidir_wire::encode_sample_body(probe_destination, &echo));
        aad::seal(
            &mut self.sessions,
            &key,
            &mut sealed,
            bidir_wire::PLAIN_PURPOSE,
            now,
        )
        .ok()?;
        let payload =
            bidir_wire::encode_forward(local, route.destination, &route.waypoints[1..], &sealed);
        let id = self.bidir_diag.samples.start(
            waypoint,
            route.destination,
            registration,
            request,
            now,
        )?;
        if self.originate(first, packet_type::WAYPOINT, &payload, now) {
            Some(id)
        } else {
            self.bidir_diag.samples.cancel(id);
            None
        }
    }

    /// 取样编号当前的状态。
    pub fn gateway_sample_state(&self, id: u64, now: Instant) -> SampleState {
        self.bidir_diag.samples.state(id, now)
    }

    /// 路径变化或调用方不再等待时放弃取样。
    pub fn cancel_gateway_sample(&mut self, id: u64) {
        self.bidir_diag.samples.cancel(id);
    }
}
