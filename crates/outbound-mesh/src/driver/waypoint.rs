use tokio::sync::watch;

use crate::config::BidirectionalWaypoint;

/// 整表更新授权。即使连续关闭再开启的通知被合并，驱动仍能识别开关变化。
pub struct WaypointSender(watch::Sender<(u64, BidirectionalWaypoint)>);

impl WaypointSender {
    pub fn new(initial: BidirectionalWaypoint) -> Self {
        Self(watch::channel((0, initial)).0)
    }

    pub fn current(&self) -> BidirectionalWaypoint {
        self.0.borrow().1.clone()
    }

    pub fn subscribe(&self) -> WaypointUpdates {
        let mut receiver = self.0.subscribe();
        let generation = receiver.borrow_and_update().0;
        WaypointUpdates {
            receiver,
            generation,
        }
    }

    pub fn replace(&self, value: BidirectionalWaypoint) {
        self.0.send_if_modified(|(generation, current)| {
            if *current == value {
                return false;
            }
            if current.enabled != value.enabled {
                *generation = generation.wrapping_add(1);
            }
            *current = value;
            true
        });
    }
}

/// 本实例的双向途经点配置及起始开关版本。
pub struct WaypointUpdates {
    pub(crate) receiver: watch::Receiver<(u64, BidirectionalWaypoint)>,
    generation: u64,
}

impl WaypointUpdates {
    pub fn channel(initial: BidirectionalWaypoint) -> (WaypointSender, Self) {
        let sender = WaypointSender::new(initial);
        let updates = sender.subscribe();
        (sender, updates)
    }

    pub(crate) async fn changed(&mut self) -> Option<(BidirectionalWaypoint, bool)> {
        self.receiver.changed().await.ok()?;
        let (generation, value) = self.receiver.borrow_and_update().clone();
        let changed = self.generation != generation;
        self.generation = generation;
        Some((value, changed))
    }
}
