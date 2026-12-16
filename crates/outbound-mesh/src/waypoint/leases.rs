//! 双向途经点登记的有效期及会话绑定，见协议 §17.2.9。

use std::collections::{btree_map::Entry, BTreeMap, BTreeSet};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use ring::rand::SecureRandom;

#[cfg(any(feature = "runtime", test))]
use super::registration::Target;
use super::registration::{Registration, Reply, MAX_REMAINING_MS};
use super::Reason;
use crate::secure::session::Namespace;

const LIFETIME: Duration = Duration::from_millis(MAX_REMAINING_MS as u64);
const RENEWAL_PERIOD: Duration = Duration::from_secs(20);
const MAX_PER_MEMBER: usize = 64;
const MAX_PER_PROCESS: usize = 4096;

pub mod initiator;

// 网络实例编号、线上登记编号。
type LeaseKey = (u64, u64);

struct Lease {
    owner: [u8; 32],
    destination: Option<[u8; 32]>,
    request: Registration,
    expires_at: Instant,
}

#[derive(Default)]
struct LeasePool {
    entries: BTreeMap<LeaseKey, Lease>,
    deadlines: BTreeSet<(Instant, LeaseKey)>,
    next_network: u64,
}

impl LeasePool {
    fn network(&self, network: u64) -> impl Iterator<Item = (&LeaseKey, &Lease)> {
        self.entries.range((network, 0)..=(network, u64::MAX))
    }

    fn expire(&mut self, now: Instant) {
        while let Some(&(expires_at, key)) = self.deadlines.first() {
            if now < expires_at {
                break;
            }
            self.remove(key);
        }
    }

    fn remove(&mut self, key: LeaseKey) {
        if let Some(lease) = self.entries.remove(&key) {
            self.deadlines.remove(&(lease.expires_at, key));
        }
    }

    fn remove_network(&mut self, network: u64) {
        let keys: Vec<_> = self.network(network).map(|(&key, _)| key).collect();
        for key in keys {
            self.remove(key);
        }
    }

    fn renew(
        &mut self,
        key: LeaseKey,
        owner: [u8; 32],
        destination: Option<[u8; 32]>,
        request: Registration,
        now: Instant,
    ) -> Reply {
        let Some(lease) = self.entries.get_mut(&key) else {
            return Reply::Denied;
        };
        if lease.owner != owner || lease.request != request {
            return Reply::Denied;
        }
        if lease.destination != destination {
            self.remove(key);
            return Reply::Denied;
        }
        let expires_at = now + LIFETIME;
        let previous = std::mem::replace(&mut lease.expires_at, expires_at);
        self.deadlines.remove(&(previous, key));
        self.deadlines.insert((expires_at, key));
        Reply::Granted(key.1)
    }
}

static PROCESS_LEASES: LazyLock<Arc<Mutex<LeasePool>>> = LazyLock::new(Arc::default);

fn lock_pool(pool: &Mutex<LeasePool>) -> MutexGuard<'_, LeasePool> {
    pool.lock().unwrap_or_else(PoisonError::into_inner)
}

/// 一条被撤销或失去授权的登记，供通知发起方（§17.2.9）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Lost {
    pub owner: [u8; 32],
    pub destination: u32,
    pub id: u64,
}

/// 一条未过期登记的只读视图。
#[derive(Clone, Copy)]
pub struct LeaseView {
    pub owner: [u8; 32],
    pub destination: Option<[u8; 32]>,
    pub request: Registration,
}

/// 末端途经点在一个网络实例内的登记。
pub struct Leases {
    pool: Arc<Mutex<LeasePool>>,
    network: u64,
}

impl Default for Leases {
    fn default() -> Self {
        Self::with_pool(Arc::clone(&PROCESS_LEASES))
    }
}

impl Leases {
    fn with_pool(pool: Arc<Mutex<LeasePool>>) -> Self {
        let network = {
            let mut leases = lock_pool(&pool);
            let network = leases.next_network;
            leases.next_network = network.checked_add(1).expect("网络实例编号耗尽");
            network
        };
        Self { pool, network }
    }

    #[cfg(test)]
    pub(crate) fn isolated() -> Self {
        Self::with_pool(Arc::default())
    }

    pub(crate) fn has_registration(
        &self,
        owner: [u8; 32],
        mut request: Registration,
        now: Instant,
    ) -> bool {
        let id = std::mem::take(&mut request.registration_id);
        lock_pool(&self.pool)
            .entries
            .get(&(self.network, id))
            .is_some_and(|lease| {
                lease.owner == owner && lease.request == request && now < lease.expires_at
            })
    }

    /// 未过期登记的所有者、目的静态身份与请求（登记编号置零）。
    pub fn lookup(&self, id: u64, now: Instant) -> Option<LeaseView> {
        let mut request = lock_pool(&self.pool)
            .entries
            .get(&(self.network, id))
            .filter(|lease| now < lease.expires_at)
            .map(|lease| (lease.owner, lease.destination, lease.request))?;
        request.2.registration_id = 0;
        Some(LeaseView {
            owner: request.0,
            destination: request.1,
            request: request.2,
        })
    }

    /// 调用方须先校验会话身份、授权、目的归属和路由。
    /// 续期找不到有效登记时返回拒绝，随机源异常时返回 `None`。
    pub fn register(
        &mut self,
        owner: [u8; 32],
        request: Registration,
        now: Instant,
        rng: &dyn SecureRandom,
    ) -> Option<Reply> {
        self.register_with_destination(owner, None, request, now, rng)
    }

    /// 将登记绑定到路由校验得到的目的静态身份。
    pub(crate) fn register_bound(
        &mut self,
        owner: [u8; 32],
        destination: [u8; 32],
        request: Registration,
        now: Instant,
        rng: &dyn SecureRandom,
    ) -> Option<Reply> {
        self.register_with_destination(owner, Some(destination), request, now, rng)
    }

    fn register_with_destination(
        &mut self,
        owner: [u8; 32],
        destination: Option<[u8; 32]>,
        mut request: Registration,
        now: Instant,
        rng: &dyn SecureRandom,
    ) -> Option<Reply> {
        let mut pool = lock_pool(&self.pool);
        pool.expire(now);
        let id = std::mem::take(&mut request.registration_id);
        if id != 0 {
            return Some(pool.renew((self.network, id), owner, destination, request, now));
        }
        let mut member_count = 0;
        let mut stale = None;
        for (&key, lease) in pool.network(self.network) {
            if lease.owner != owner {
                continue;
            }
            if lease.request == request {
                if lease.destination != destination {
                    stale = Some(key);
                    continue;
                }
                let remaining_ms = (lease.expires_at - now)
                    .as_nanos()
                    .div_ceil(1_000_000)
                    .min(u128::from(MAX_REMAINING_MS)) as u32;
                return Some(Reply::Duplicate {
                    id: key.1,
                    remaining_ms,
                });
            }
            member_count += 1;
        }
        if let Some(key) = stale {
            pool.remove(key);
        }
        if member_count >= MAX_PER_MEMBER || pool.entries.len() >= MAX_PER_PROCESS {
            return Some(Reply::Capacity);
        }
        drop(pool);
        let expires_at = now + LIFETIME;
        loop {
            let mut random = [0; 8];
            rng.fill(&mut random).ok()?;
            let id = u64::from_le_bytes(random);
            if id == 0 || stale == Some((self.network, id)) {
                continue;
            }
            let mut pool = lock_pool(&self.pool);
            pool.expire(now);
            // 取随机数期间其他网络可能已经占满全进程份额。
            if pool.entries.len() >= MAX_PER_PROCESS {
                return Some(Reply::Capacity);
            }
            let key = (self.network, id);
            if let Entry::Vacant(entry) = pool.entries.entry(key) {
                entry.insert(Lease {
                    owner,
                    destination,
                    request,
                    expires_at,
                });
                pool.deadlines.insert((expires_at, key));
                return Some(Reply::Granted(id));
            }
        }
    }

    /// 仅登记所属身份可以撤销，重复撤销没有副作用。
    pub fn revoke(&mut self, owner: [u8; 32], id: u64) {
        let mut pool = lock_pool(&self.pool);
        let key = (self.network, id);
        if pool
            .entries
            .get(&key)
            .is_some_and(|lease| lease.owner == owner)
        {
            pool.remove(key);
        }
    }

    pub fn expire(&mut self, now: Instant) {
        lock_pool(&self.pool).expire(now);
    }

    #[cfg(any(feature = "runtime", test))]
    pub(crate) fn retain_authorized(
        &mut self,
        now: Instant,
        allows: impl Fn([u8; 32], Target) -> bool,
    ) -> Vec<Lost> {
        self.retain_registrations(now, |owner, request, _| allows(owner, request.target))
    }

    pub(crate) fn retain_registrations(
        &mut self,
        now: Instant,
        allows: impl Fn([u8; 32], Registration, Option<[u8; 32]>) -> bool,
    ) -> Vec<Lost> {
        let registrations: Vec<_> = {
            let mut pool = lock_pool(&self.pool);
            pool.expire(now);
            pool.network(self.network)
                .map(|(&key, lease)| (key, lease.owner, lease.request, lease.destination))
                .collect()
        };
        let removed: Vec<_> = registrations
            .into_iter()
            .filter_map(|(key, owner, request, destination)| {
                (!allows(owner, request, destination)).then_some(Lost {
                    owner,
                    destination: request.final_peer_id,
                    id: key.1,
                })
            })
            .collect();
        if removed.is_empty() {
            return removed;
        }
        let mut pool = lock_pool(&self.pool);
        for lost in &removed {
            pool.remove((self.network, lost.id));
        }
        removed
    }
}

impl Drop for Leases {
    fn drop(&mut self) {
        lock_pool(&self.pool).remove_network(self.network);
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
    /// 立即用原登记编号发起续期，续期成功后才可使用登记。
    Renew {
        id: u64,
        due_at: Instant,
        expires_at: Instant,
    },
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
                remaining_ms: remaining_ms @ 1..=MAX_REMAINING_MS,
            }) if self.registration_id == 0 && id != 0 => {
                let expires_at = self.sent_at + Duration::from_millis(u64::from(remaining_ms));
                if now >= expires_at {
                    return Err(Reason::BidirectionalUnavailable);
                }
                Ok(PendingOutcome::Renew {
                    id,
                    due_at: now,
                    expires_at,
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
    use std::net::Ipv4Addr;
    use std::sync::Barrier;

    use ring::rand::SystemRandom;

    use super::*;

    fn subnet_request(host: u8) -> Registration {
        Registration {
            final_peer_id: 3,
            target: Target::Subnet(Ipv4Addr::new(198, 51, 100, host).into()),
            registration_id: 0,
        }
    }

    fn granted(reply: Option<Reply>) -> u64 {
        let Some(Reply::Granted(id)) = reply else {
            panic!("登记未成功");
        };
        id
    }

    #[test]
    fn only_the_owner_can_renew_or_revoke_an_unexpired_lease() {
        let now = Instant::now();
        let rng = SystemRandom::new();
        let mut leases = Leases::isolated();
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
        let mut leases = Leases::isolated();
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
        {
            let pool = lock_pool(&leases.pool);
            assert_eq!(pool.entries.len(), 1);
            assert!(pool.entries.values().all(|lease| lease.owner == [2; 32]));
        }
        // 授权检查可以回查租约池。
        let pool = Arc::clone(&leases.pool);
        leases.retain_authorized(now, |_, _| lock_pool(&pool).entries.is_empty());
        assert!(lock_pool(&pool).entries.is_empty());
    }

    #[test]
    fn renewal_requires_the_original_destination_identity() {
        let now = Instant::now();
        let rng = SystemRandom::new();
        let mut leases = Leases::isolated();
        let owner = [1; 32];
        let destination = [2; 32];
        let replacement = [3; 32];
        let mut request = subnet_request(1);
        let id = granted(leases.register_bound(owner, destination, request, now, &rng));
        request.registration_id = id;
        assert_eq!(
            leases.register_bound(owner, destination, request, now, &rng),
            Some(Reply::Granted(id))
        );
        assert_eq!(
            leases.register_bound(replacement, replacement, request, now, &rng),
            Some(Reply::Denied)
        );
        assert!(leases.has_registration(owner, request, now));
        assert_eq!(
            leases.register_bound(owner, replacement, request, now, &rng),
            Some(Reply::Denied)
        );
        assert!(!leases.has_registration(owner, request, now));
        assert_eq!(
            leases.register_bound(owner, destination, request, now, &rng),
            Some(Reply::Denied)
        );
    }

    #[test]
    fn replacing_the_destination_identity_reuses_the_slot_but_allocates_a_new_id() {
        let now = Instant::now();
        let rng = SystemRandom::new();
        let mut leases = Leases::isolated();
        let owner = [1; 32];
        let destination = [2; 32];
        let replacement = [3; 32];
        let request = subnet_request(1);
        let old_id = granted(leases.register_bound(owner, destination, request, now, &rng));
        for host in 2..=MAX_PER_MEMBER as u8 {
            granted(leases.register_bound(owner, destination, subnet_request(host), now, &rng));
        }

        let id = granted(leases.register_bound(owner, replacement, request, now, &rng));
        let old_request = Registration {
            registration_id: old_id,
            ..request
        };
        assert_ne!(id, old_id);
        assert!(!leases.has_registration(owner, old_request, now));
        assert_eq!(
            leases.register_bound(owner, replacement, request, now, &rng),
            Some(Reply::Duplicate {
                id,
                remaining_ms: MAX_REMAINING_MS,
            })
        );
        assert_eq!(
            leases.register_bound(owner, replacement, old_request, now, &rng),
            Some(Reply::Denied)
        );
        let extra = subnet_request(MAX_PER_MEMBER as u8 + 1);
        assert_eq!(
            leases.register_bound(owner, replacement, extra, now, &rng),
            Some(Reply::Capacity)
        );
    }

    #[test]
    fn member_capacity_preserves_existing_leases_and_releases_revoked_slots() {
        let now = Instant::now();
        let rng = SystemRandom::new();
        let mut leases = Leases::isolated();
        let request = subnet_request(1);
        let owner = [1; 32];
        let id = granted(leases.register(owner, request, now, &rng));
        for host in 2..=MAX_PER_MEMBER as u8 {
            granted(leases.register(owner, subnet_request(host), now, &rng));
        }

        let extra = subnet_request(MAX_PER_MEMBER as u8 + 1);
        let now = now + RENEWAL_PERIOD;
        assert_eq!(
            leases.register(owner, extra, now, &rng),
            Some(Reply::Capacity)
        );
        assert_eq!(
            leases.register(owner, request, now, &rng),
            Some(Reply::Duplicate {
                id,
                remaining_ms: 40_000,
            })
        );
        let renewal = Registration {
            registration_id: id,
            ..request
        };
        assert_eq!(
            leases.register(owner, renewal, now, &rng),
            Some(Reply::Granted(id))
        );
        leases.revoke([2; 32], id);
        assert_eq!(
            leases.register(owner, extra, now, &rng),
            Some(Reply::Capacity)
        );
        granted(leases.register([2; 32], extra, now, &rng));
        let mut other_network = Leases::with_pool(Arc::clone(&leases.pool));
        granted(other_network.register(owner, extra, now, &rng));
        leases.revoke(owner, id);
        granted(leases.register(owner, extra, now, &rng));
    }

    #[test]
    fn networks_share_the_last_slot_and_reclaim_entries_from_an_idle_network() {
        let start = Instant::now();
        let rng = SystemRandom::new();
        let request = subnet_request(1);
        let owner = [1; 32];
        let pool = Arc::default();
        let mut idle = Leases::with_pool(Arc::clone(&pool));
        let id = granted(idle.register(owner, request, start, &rng));
        let now = start + RENEWAL_PERIOD;
        let mut bulk = Leases::with_pool(Arc::clone(&pool));
        let bulk_id = granted(bulk.register([0; 32], request, now, &rng));
        for index in 1..MAX_PER_PROCESS - 2 {
            let owner = [(index / MAX_PER_MEMBER) as u8; 32];
            let request = subnet_request((index % MAX_PER_MEMBER) as u8 + 1);
            granted(bulk.register(owner, request, now, &rng));
        }
        let mut left = Leases::with_pool(Arc::clone(&pool));
        let mut right = Leases::with_pool(Arc::clone(&pool));
        let barrier = Barrier::new(2);
        let register = |leases: &mut Leases| {
            barrier.wait();
            leases.register(owner, request, now, &SystemRandom::new())
        };
        let (left_result, right_result) = std::thread::scope(|scope| {
            let left = scope.spawn(|| register(&mut left));
            let right = register(&mut right);
            (left.join().unwrap(), right)
        });
        let (winner, mut loser) = match (left_result, right_result) {
            (Some(Reply::Granted(_)), Some(Reply::Capacity)) => (left, right),
            (Some(Reply::Capacity), Some(Reply::Granted(_))) => (right, left),
            _ => panic!("仅一个网络应获得最后一个登记名额"),
        };
        assert_eq!(
            idle.register(owner, request, now, &rng),
            Some(Reply::Duplicate {
                id,
                remaining_ms: 40_000,
            })
        );
        let bulk_renewal = Registration {
            registration_id: bulk_id,
            ..request
        };
        assert_eq!(
            bulk.register([0; 32], bulk_renewal, now, &rng),
            Some(Reply::Granted(bulk_id))
        );
        assert_eq!(
            loser.register(owner, request, now, &rng),
            Some(Reply::Capacity)
        );
        granted(loser.register(owner, request, start + LIFETIME, &rng));
        // 较旧的时刻快照不能恢复由另一网络清除的租约。
        let renewal = Registration {
            registration_id: id,
            ..request
        };
        assert_eq!(
            idle.register(owner, renewal, now, &rng),
            Some(Reply::Denied)
        );
        assert_eq!(lock_pool(&pool).entries.len(), MAX_PER_PROCESS);
        drop(winner);
        granted(idle.register(owner, request, start + LIFETIME, &rng));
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
        let Ok(PendingOutcome::Renew { id, .. }) = finish(0, session, duplicate) else {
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

    #[test]
    fn a_lost_reply_retry_preserves_the_original_deadline_until_renewal() {
        let start = Instant::now();
        let retry_at = start + Duration::from_secs(50);
        let expires_at = start + LIFETIME;
        let received = retry_at + Duration::from_millis(250);
        let session = RequestSession {
            peer: 1,
            namespace: Namespace::Direct,
            generation: 2,
            identity: [3; 32],
        };
        let rng = SystemRandom::new();
        let mut leases = Leases::isolated();
        let request = subnet_request(1);
        let id = granted(leases.register(session.identity, request, start, &rng));
        let duplicate = leases.register(session.identity, request, retry_at, &rng);
        assert_eq!(
            duplicate,
            Some(Reply::Duplicate {
                id,
                remaining_ms: 10_000,
            })
        );
        let retry = |at| {
            Pending {
                session,
                registration_id: 0,
                sent_at: retry_at,
            }
            .finish(Some(session), duplicate, at)
        };
        let Ok(PendingOutcome::Renew {
            id: returned,
            due_at,
            expires_at: deadline,
        }) = retry(received)
        else {
            panic!("重复登记须先续期");
        };
        assert_eq!((returned, due_at, deadline), (id, received, expires_at));
        assert_eq!(
            retry(expires_at).err(),
            Some(Reason::BidirectionalUnavailable)
        );

        let renewal = Registration {
            registration_id: id,
            ..request
        };
        let reply = leases.register(session.identity, renewal, due_at, &rng);
        let pending = Pending {
            session,
            registration_id: id,
            sent_at: due_at,
        };
        let Ok(PendingOutcome::Active(lease)) = pending.finish(Some(session), reply, due_at) else {
            panic!("续期成功后须建立可用登记");
        };
        assert_eq!(lease.registration_id(expires_at), Some(id));
        assert_eq!(lease.registration_id(due_at + LIFETIME), None);
    }
}
