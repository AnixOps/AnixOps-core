//! 双向途经点登记的有效期及会话绑定，见协议 §17.2.9。

use std::collections::{hash_map::Entry, HashMap};
use std::time::{Duration, Instant};

use ring::rand::SecureRandom;

#[cfg(any(feature = "runtime", test))]
use super::registration::Target;
use super::registration::{Registration, Reply, MAX_REMAINING_MS};
use super::Reason;
use crate::secure::session::Namespace;

const LIFETIME: Duration = Duration::from_millis(MAX_REMAINING_MS as u64);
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
    pub(crate) fn has_registration(
        &self,
        owner: [u8; 32],
        mut request: Registration,
        now: Instant,
    ) -> bool {
        let id = std::mem::take(&mut request.registration_id);
        self.entries.get(&id).is_some_and(|lease| {
            lease.owner == owner && lease.request == request && now < lease.expires_at
        })
    }

    /// 调用方须先校验会话身份、授权、目的归属和路由。
    /// 续期找不到有效登记时返回拒绝，随机源异常时返回 `None`。
    pub fn register(
        &mut self,
        owner: [u8; 32],
        mut request: Registration,
        now: Instant,
        rng: &dyn SecureRandom,
    ) -> Option<Reply> {
        self.expire(now);
        let id = std::mem::take(&mut request.registration_id);
        if id != 0 {
            let Some(lease) = self.entries.get_mut(&id) else {
                return Some(Reply::Denied);
            };
            if lease.owner != owner || lease.request != request {
                return Some(Reply::Denied);
            }
            lease.expires_at = now + LIFETIME;
            return Some(Reply::Granted(id));
        }
        for (&id, lease) in &self.entries {
            if lease.owner == owner && lease.request == request {
                let remaining_ms = (lease.expires_at - now)
                    .as_nanos()
                    .div_ceil(1_000_000)
                    .min(u128::from(MAX_REMAINING_MS)) as u32;
                return Some(Reply::Duplicate { id, remaining_ms });
            }
        }
        loop {
            let mut random = [0; 8];
            rng.fill(&mut random).ok()?;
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

    #[cfg(any(feature = "runtime", test))]
    pub(crate) fn retain_authorized(
        &mut self,
        now: Instant,
        allows: impl Fn([u8; 32], Target) -> bool,
    ) {
        self.entries.retain(|_, lease| {
            now < lease.expires_at && allows(lease.owner, lease.request.target)
        });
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

/// 发起端处理登记响应后的状态。
pub enum PendingOutcome {
    Active(ClientLease),
    /// 先用原登记编号发起续期，续期成功后才可使用登记。
    Renew(u64),
}

impl Pending {
    /// 处理已匹配 RPC 事务的响应。计时从发出请求时开始。
    pub fn finish(
        self,
        session: Option<RequestSession>,
        reply: Option<Reply>,
        now: Instant,
    ) -> Result<PendingOutcome, Reason> {
        if session != Some(self.session) || now >= self.sent_at + LIFETIME {
            return Err(Reason::BidirectionalUnavailable);
        }
        match reply {
            Some(Reply::Granted(id))
                if id != 0 && (self.registration_id == 0 || self.registration_id == id) =>
            {
                Ok(PendingOutcome::Active(ClientLease {
                    id,
                    sent_at: self.sent_at,
                }))
            }
            Some(Reply::Duplicate {
                id,
                remaining_ms: 1..=MAX_REMAINING_MS,
            }) if self.registration_id == 0 && id != 0 => Ok(PendingOutcome::Renew(id)),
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

    #[test]
    fn only_the_owner_can_renew_or_revoke_an_unexpired_lease() {
        let now = Instant::now();
        let rng = SystemRandom::new();
        let mut leases = Leases::default();
        let owner = [1; 32];
        let mut request = Registration {
            final_peer_id: 3,
            target: Target::Subnet("198.51.100.8".parse().unwrap()),
            registration_id: 1,
        };
        assert_eq!(
            leases.register(owner, request, now, &rng),
            Some(Reply::Denied)
        );
        request.registration_id = 0;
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
        assert_eq!(
            leases.register([2; 32], request, now, &rng),
            Some(Reply::Denied)
        );
        let renew_at = now + RENEWAL_PERIOD;
        let granted = Some(Reply::Granted(id));
        request.registration_id = id;
        leases.revoke([2; 32], id);
        assert_eq!(leases.register(owner, request, renew_at, &rng), granted);
        let at = renew_at + LIFETIME - Duration::from_nanos(1);
        request.registration_id = 0;
        for (at, remaining_ms) in [(renew_at, 60_000), (at, 1)] {
            assert_eq!(
                leases.register(owner, request, at, &rng),
                Some(Reply::Duplicate { id, remaining_ms })
            );
        }
        request.registration_id = id;
        let unauthorized = leases.register([2; 32], request, at, &rng);
        assert_eq!(unauthorized, Some(Reply::Denied));
        let expired = leases.register(owner, request, renew_at + LIFETIME, &rng);
        assert_eq!(expired, Some(Reply::Denied));
    }

    #[test]
    fn authorization_updates_retain_only_covered_leases() {
        let now = Instant::now();
        let rng = SystemRandom::new();
        let mut leases = Leases::default();
        let request = Registration {
            final_peer_id: 3,
            target: Target::Subnet("198.51.100.8".parse().unwrap()),
            registration_id: 0,
        };
        for owner in [[1; 32], [2; 32]] {
            assert!(matches!(
                leases.register(owner, request, now, &rng),
                Some(Reply::Granted(_))
            ));
        }
        let narrower = Target::Subnet("198.51.100.9".parse().unwrap());
        leases.retain_authorized(now, |owner, target| owner == [2; 32] || target == narrower);
        assert_eq!(leases.entries.len(), 1);
        assert!(leases.entries.values().all(|lease| lease.owner == [2; 32]));
        leases.retain_authorized(now, |_, _| false);
        assert!(leases.entries.is_empty());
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
        let finish = |registration_id, received, reply| {
            Pending {
                session,
                registration_id,
                sent_at: now,
            }
            .finish(Some(received), Some(reply), now)
        };
        let rekeyed = RequestSession {
            generation: 5,
            ..session
        };
        let unavailable = Some(Reason::BidirectionalUnavailable);
        assert_eq!(finish(150, rekeyed, Reply::Granted(150)).err(), unavailable);
        assert_eq!(finish(150, session, Reply::Granted(151)).err(), unavailable);
        assert_eq!(
            finish(150, session, Reply::Denied).err(),
            Some(Reason::BidirectionalDenied)
        );
        assert_eq!(
            finish(150, session, Reply::Capacity).err(),
            Some(Reason::BidirectionalCapacity)
        );
        let duplicate = Reply::Duplicate {
            id: 150,
            remaining_ms: 1,
        };
        assert_eq!(finish(0, rekeyed, duplicate).err(), unavailable);
        assert_eq!(finish(150, session, duplicate).err(), unavailable);
        let Ok(PendingOutcome::Renew(id)) = finish(0, session, duplicate) else {
            panic!("重复登记须先续期");
        };
        assert_eq!(id, 150);
        let Ok(PendingOutcome::Active(lease)) = finish(id, session, Reply::Granted(id)) else {
            panic!("续期成功后须建立可用登记");
        };
        assert_eq!(lease.registration_id(now), Some(150));
        assert!(!lease.renewal_due(now + Duration::from_secs(19)));
        assert!(lease.renewal_due(now + RENEWAL_PERIOD));
        assert_eq!(lease.registration_id(now + LIFETIME), None);
    }
}
