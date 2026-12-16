//! The values the path engine hands to the node: how to send a packet, the
//! probes, relayed answers, counters and the status of each path.

use std::net::IpAddr;

use crate::config::PathTarget;
use crate::waypoint::{Echo, Next, PathError, Reason};

/// How the node sends one IP packet that matched a path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Route {
    /// Default routing (spec §13).
    Default,
    /// Encapsulate through these waypoints (spec §17.2.5).
    Encapsulate(Vec<u32>),
    /// Plain packet through the connection to this neighbour.
    FirstHop(u32),
    /// 双向路径：经末端途经点转换（§17.2.9），由 `Node::send_bidirectional` 发送，
    /// 不改走默认路径。
    Bidirectional(BidirectionalRoute),
    /// 双向路径未生效（等待、回落）：新流按默认选路并固定该流，已转换的流冻结丢弃，
    /// 由 `Node::route_bidirectional_fallback` 处理（§17.2.9 回落）。`clear` 为真表示
    /// 原因是授权撤销或缺少能力，须先清除该目的的登记与流。
    BidirectionalFallback { clear: bool },
}

/// 一个双向目的当前生效的路径。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BidirectionalRoute {
    /// 已在实际目的处截短的有效途经点序列，最后一个是末端 W。
    pub waypoints: Vec<u32>,
    /// 实际目的节点 B。
    pub destination: u32,
    /// 所选配置及途经点顺序的版本，变化时旧登记被撤销。
    pub revision: u64,
}

/// What to do with an outgoing IP packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outbound {
    pub route: Route,
    /// Lower the MSS of a TCP SYN or SYN-ACK to this (spec §17.2.5, size,
    /// rule 2).
    pub mss: Option<u16>,
}

impl Outbound {
    pub(super) const DEFAULT: Self = Self {
        route: Route::Default,
        mss: None,
    };

    /// 双向路径未生效时的选路，见 [`Route::BidirectionalFallback`]。
    pub(super) const fn bidirectional_fallback(clear: bool) -> Self {
        Self {
            route: Route::BidirectionalFallback { clear },
            mss: None,
        }
    }
}

/// A probe to send: to `waypoints[0]`, carrying the rest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Probe {
    pub waypoints: Vec<u32>,
    pub destination: u32,
    pub token: u64,
}

/// The outer header of a type-40 packet that reached its waypoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Outer {
    pub from: u32,
    pub forward_counter: u8,
    pub latency_first: bool,
}

/// What a waypoint sends after a Forward or Probe (rate limits and the
/// source's capability already applied).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Relayed {
    pub echo: Option<Echo>,
    pub error: Option<PathError>,
    pub next: Option<Next>,
    /// The inner packet to relay to (or handle as) its destination.
    pub release: Option<Vec<u8>>,
}

/// Counters for the status.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PathCounters {
    /// Type-40 packets a waypoint dropped: malformed, failed checks, or a
    /// next waypoint it has not confirmed.
    pub dropped: u64,
    /// Packets sent by default routing because the outer packet would
    /// exceed 1424 bytes (spec §17.2.5, size, rule 1).
    pub oversize: u64,
    /// Path errors refused by the source (spec §17.2.5 rule 7).
    pub refused_errors: u64,
    /// Echoes that matched no open probe.
    pub refused_echoes: u64,
    /// Errors and echoes over the rate limits.
    pub limited: u64,
    /// Triggered capability queries dropped (spec §17.2.4).
    pub dropped_queries: u64,
    /// Echoes with status 2 (spec §17.2.6 rule 3).
    pub not_encapsulable: u64,
}

/// One path in the status (`mesh-status.md`, `paths[]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathStatus {
    pub id: String,
    pub target: PathTarget,
    pub via: Vec<IpAddr>,
    pub bidirectional: bool,
    pub state: &'static str,
    pub reason: Option<Reason>,
    /// The node the reason names.
    pub unreachable: Option<IpAddr>,
    /// 双向路径：已跟踪目的按网关、状态及原因的汇总；其余路径为 `None`。
    pub destinations: Option<Vec<DestinationState>>,
}

/// 同一网关、状态及原因的已跟踪目的（`mesh-status.md`，`destinationStates`）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DestinationState {
    /// 实际通告者的虚拟地址，无法解析时为 `None`。
    pub gateway: Option<IpAddr>,
    /// `active` 或 `fallback`。
    pub state: &'static str,
    pub reason: Option<Reason>,
    pub unreachable: Option<IpAddr>,
    pub count: u32,
}

/// 一个目的在发起端登记表中的当前结果。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Registration {
    /// 没有登记状态（尚未发送或已清理）。
    Unknown,
    /// 等待登记响应。
    Waiting,
    Registered,
    /// 登记被拒绝或失败，原因见 [`Reason`]。
    Refused(Reason),
}
