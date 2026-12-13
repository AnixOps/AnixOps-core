//! 双向途经点登记的有效期及会话绑定，见协议 §17.2.9。

use std::collections::{hash_map::Entry, HashMap};
use std::time::{Duration, Instant};

use ring::rand::SecureRandom;

use super::registration::{Registration, Reply};
use super::Reason;
use crate::secure::session::Namespace;

const LIFETIME: Duration = Duration::from_secs(60);
const RENEWAL_PERIOD: Duration = Duration::from_secs(20);

struct Lease {
    owner: [u8; 32],
    request: Registration,
    expires_at: Instant,
}

/// 末端途经点在一个网络实例内的登记。
#[derive(Default)]
pub struct Leases {
    entries: HashMap<u64, Lease>,
}

impl Leases {
    /// 调用方须先校验会话身份、授权、目的归属和路由。
    /// 续期找不到有效登记时返回 `None`。
    pub fn register(
        &mut self,
        owner: [u8; 32],
        mut request: Registration,
        now: Instant,
        rng: &dyn SecureRandom,
    ) -> Option<Reply> {
        self.expire(now);
        let id = request.registration_id;
        request.registration_id = 0;
        if id != 0 {
            let lease = self.entries.get_mut(&id)?;
            if lease.owner != owner || lease.request != request {
                return Some(Reply::Denied);
            }
            lease.expires_at = now + LIFETIME;
            return Some(Reply::Granted(id));
        }
        for (&id, lease) in &self.entries {
            if lease.owner == owner && lease.request == request {
                return Some(Reply::Granted(id));
            }
        }
        loop {
            let mut random = [0; 8];
            if rng.fill(&mut random).is_err() {
                return Some(Reply::Unavailable);
            }
            let id = u64::from_le_bytes(random);
            if id == 0 {
                continue;
            }
            if let Entry::Vacant(entry) = self.entries.entry(id) {
                entry.insert(Lease {
                    owner,
                    request,
                    expires_at: now + LIFETIME,
                });
                return Some(Reply::Granted(id));
            }
        }
    }

    /// 仅登记所属身份可以撤销，重复撤销没有副作用。
    pub fn revoke(&mut self, owner: [u8; 32], id: u64) {
        if self.entries.get(&id).map(|lease| lease.owner) == Some(owner) {
            self.entries.remove(&id);
        }
    }

    pub fn expire(&mut self, now: Instant) {
        self.entries.retain(|_, lease| now < lease.expires_at);
    }
}

/// 发出请求时同一网络实例内的已认证会话。
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RequestSession {
    pub peer: u32,
    pub namespace: Namespace,
    pub generation: u32,
    pub identity: [u8; 32],
}

/// 发起端对一次登记或续期请求的关联状态。
pub struct Pending {
    pub session: RequestSession,
    pub registration_id: u64,
    pub sent_at: Instant,
}

impl Pending {
    /// 处理已匹配 RPC 事务的响应。计时从发出请求时开始。
    pub fn finish(
        self,
        session: Option<RequestSession>,
        reply: Option<Reply>,
        now: Instant,
    ) -> Result<ClientLease, Reason> {
        if session != Some(self.session) || now >= self.sent_at + LIFETIME {
            return Err(Reason::BidirectionalUnavailable);
        }
        match reply {
            Some(Reply::Granted(id))
                if id != 0 && (self.registration_id == 0 || self.registration_id == id) =>
            {
                Ok(ClientLease {
                    id,
                    sent_at: self.sent_at,
                })
            }
            Some(Reply::Denied) => Err(Reason::BidirectionalDenied),
            Some(Reply::Capacity) => Err(Reason::BidirectionalCapacity),
            _ => Err(Reason::BidirectionalUnavailable),
        }
    }
}

/// 发起端在一个目的范围内成功登记后持有的租约。
pub struct ClientLease {
    id: u64,
    sent_at: Instant,
}

impl ClientLease {
    pub fn registration_id(&self, now: Instant) -> Option<u64> {
        (now < self.sent_at + LIFETIME).then_some(self.id)
    }

    pub fn renewal_due(&self, now: Instant) -> bool {
        self.sent_at + RENEWAL_PERIOD <= now && now < self.sent_at + LIFETIME
    }
}

#[cfg(test)]
mod tests {
    use ring::rand::SystemRandom;

    use super::*;
    use crate::waypoint::registration::Target;

    #[test]
    fn only_the_owner_can_renew_or_revoke_an_unexpired_lease() {
        let now = Instant::now();
        let rng = SystemRandom::new();
        let mut leases = Leases::default();
        let owner = [1; 32];
        let mut request = Registration {
            final_peer_id: 3,
            target: Target::Subnet("198.51.100.8".parse().unwrap()),
            registration_id: 0,
        };
        let Some(Reply::Granted(id)) = leases.register(owner, request, now, &rng) else {
            panic!("登记未成功");
        };
        let Some(Reply::Granted(other)) = leases.register([2; 32], request, now, &rng) else {
            panic!("第二项登记未成功");
        };
        assert!(id != 0 && id != other);
        leases.revoke([2; 32], other);
        leases.revoke([2; 32], other);
        request.registration_id = other;
        assert_eq!(leases.register([2; 32], request, now, &rng), None);
        let renew_at = now + RENEWAL_PERIOD;
        let granted = Some(Reply::Granted(id));
        request.registration_id = 0;
        assert_eq!(leases.register(owner, request, renew_at, &rng), granted);
        request.registration_id = id;
        leases.revoke([2; 32], id);
        assert_eq!(leases.register(owner, request, renew_at, &rng), granted);
        let at = renew_at + LIFETIME - Duration::from_millis(1);
        let unauthorized = leases.register([2; 32], request, at, &rng);
        assert_eq!(unauthorized, Some(Reply::Denied));
        let expired = leases.register(owner, request, renew_at + LIFETIME, &rng);
        assert_eq!(expired, None);
    }

    #[test]
    fn responses_require_the_exact_session_and_renew_the_same_id() {
        let now = Instant::now();
        let session = RequestSession {
            peer: 1,
            namespace: Namespace::Direct,
            generation: 2,
            identity: [3; 32],
        };
        let finish = |received, reply| {
            Pending {
                session,
                registration_id: 150,
                sent_at: now,
            }
            .finish(Some(received), Some(reply), now)
        };
        let rekeyed = RequestSession {
            generation: 5,
            ..session
        };
        let unavailable = Some(Reason::BidirectionalUnavailable);
        assert_eq!(finish(rekeyed, Reply::Granted(150)).err(), unavailable);
        assert_eq!(finish(session, Reply::Granted(151)).err(), unavailable);
        assert_eq!(
            finish(session, Reply::Denied).err(),
            Some(Reason::BidirectionalDenied)
        );
        assert_eq!(
            finish(session, Reply::Capacity).err(),
            Some(Reason::BidirectionalCapacity)
        );
        let lease = finish(session, Reply::Granted(150)).unwrap();
        assert_eq!(lease.registration_id(now), Some(150));
        assert!(!lease.renewal_due(now + Duration::from_secs(19)));
        assert!(lease.renewal_due(now + RENEWAL_PERIOD));
        assert_eq!(lease.registration_id(now + LIFETIME), None);
    }
}
