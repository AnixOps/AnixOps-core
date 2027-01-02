//! Probing and NAT traversal (§8).
//!
//! Everything here is caller driven like [`crate::Manager`]: time and randomness
//! come in as arguments and nothing opens a socket. [`Nat`] joins the parts to a
//! manager. The `portmap` feature adds the socket side of the port mapping
//! client.
//!
//! The host owes what only the platform can do (§8.2 points 5 and 6): the
//! carrier sockets must bypass the virtual interface, [`NatHost::via_tunnel`]
//! must answer from the routing table, and [`Exclusions`] must hold every
//! virtual and advertised prefix of this machine.

mod bloom;
mod budget;
mod candidate_set;
mod candidates;
mod coordinator;
mod exchange;
mod filter;
mod path;
mod portmap;
#[cfg(feature = "portmap")]
pub mod portmap_io;
mod predict;
mod probe;
mod reflect;
mod region;
mod responder;
mod traversal;
mod wire;

pub use budget::ProbeProfile;
pub(crate) use budget::{ReplyWindow, ResponseBudget};
pub use candidate_set::{
    Candidate, CandidateKind, CandidateSet, CandidateStore, SetRejection, CANDIDATE_SET,
    DEFAULT_TTL_SECS, MAX_CANDIDATES,
};
pub use candidates::{LocalCandidates, LocalSources};
pub use coordinator::{graph_exclusions, graph_sign_keys, Nat, NatConfig, NatHost};
pub use filter::{global_unicast, CandidateFilter, Exclusions, Net, Rejection};
pub use path::{PathAction, PathState, PathSupervisor, PathView};
pub use portmap::{Mapping, MappingClient, MappingProtocol, PORTMAP_CLIENT_PORT, PORTMAP_PORT};
pub use predict::{predict_ports, predicted_from_reflexive};
pub use probe::{Probe, ProbeKey, ProbeKind, PROBE_LEN};
pub use reflect::{ReflectClient, ReflectServer, REFLECT_REQ, REFLECT_RESP};
pub use region::{RegionPending, RegionReply, RegionRequest, RegionResponder};
pub use traversal::{Send as ProbeSend, Traversal, Verified};
pub(crate) use wire::observed_address;
