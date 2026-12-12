//! Initial route snapshot messages for Profile networks (spec §15.10.3).

use crate::wire::pb::{PbError, Reader, Value, Writer};

pub const SERVICE: &str = "ProfileRouteSyncRpc";
pub const METHOD: u32 = 1;
pub const MAX_ITEMS: usize = 4096;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sessions {
    pub requester: u64,
    pub responder: u64,
}

impl Sessions {
    pub fn encode(&self) -> Vec<u8> {
        self.writer().finish()
    }

    pub fn decode(message: &[u8]) -> Result<Self, PbError> {
        let mut sessions = Self::default();
        let mut reader = Reader::new(message);
        while let Some((field, value)) = reader.next()? {
            sessions.read(field, value)?;
        }
        Ok(sessions)
    }

    fn writer(&self) -> Writer {
        let mut writer = Writer::new();
        writer.u64(1, self.requester).u64(2, self.responder);
        writer
    }

    fn read(&mut self, field: u32, value: Value<'_>) -> Result<(), PbError> {
        match field {
            1 => self.requester = value.u64(field)?,
            2 => self.responder = value.u64(field)?,
            _ => {}
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Item {
    pub peer_id: u32,
    pub route_id: u64,
    pub route_version: u32,
    pub conn_version: u32,
}

impl Item {
    fn encode(&self) -> Vec<u8> {
        let mut writer = Writer::new();
        writer
            .u32(1, self.peer_id)
            .u64(2, self.route_id)
            .u32(3, self.route_version)
            .u32(4, self.conn_version);
        writer.finish()
    }

    fn decode(message: &[u8]) -> Result<Self, PbError> {
        let mut item = Self::default();
        let mut reader = Reader::new(message);
        while let Some((field, value)) = reader.next()? {
            match field {
                1 => item.peer_id = value.u32(field)?,
                2 => item.route_id = value.u64(field)?,
                3 => item.route_version = value.u32(field)?,
                4 => item.conn_version = value.u32(field)?,
                _ => {}
            }
        }
        Ok(item)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub sessions: Sessions,
    /// `None` means the responder has no complete snapshot yet.
    pub items: Option<Vec<Item>>,
}

pub(crate) fn valid_items(items: &[Item]) -> bool {
    !items.is_empty()
        && items.len() <= MAX_ITEMS
        && items
            .iter()
            .all(|item| item.route_version != 0 && item.conn_version != 0)
        && items
            .windows(2)
            .all(|pair| pair[0].peer_id < pair[1].peer_id)
}

impl Snapshot {
    /// Bounded by `MAX_ITEMS` and the sizes of the four scalar item fields.
    /// An incomplete manifest is encoded as a reply with `ready = false`.
    pub fn encode(&self) -> Vec<u8> {
        let mut writer = self.sessions.writer();
        if let Some(items) = self.items.as_deref().filter(|items| valid_items(items)) {
            writer.bool(3, true);
            for item in items {
                writer.message(4, &item.encode());
            }
        }
        writer.finish()
    }

    pub fn decode(message: &[u8]) -> Result<Self, PbError> {
        let mut sessions = Sessions::default();
        let mut ready = false;
        let mut items = Vec::new();
        let mut reader = Reader::new(message);
        while let Some((field, value)) = reader.next()? {
            match field {
                3 => ready = value.bool(field)?,
                4 => {
                    if items.len() == MAX_ITEMS {
                        return Err(PbError::TooMany(field));
                    }
                    items.push(Item::decode(value.bytes(field)?)?);
                }
                _ => sessions.read(field, value)?,
            }
        }
        if (ready && !valid_items(&items)) || (!ready && !items.is_empty()) {
            return Err(PbError::BadValue(4));
        }
        Ok(Self {
            sessions,
            items: ready.then_some(items),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_echoes_sessions_and_obeys_wire_defaults() {
        let sessions = Sessions {
            requester: 0,
            responder: 2,
        };
        let request = [16, 2];
        assert_eq!(sessions.encode(), request);
        assert_eq!(Sessions::decode(&request), Ok(sessions));
        let mut snapshot = Snapshot {
            sessions,
            items: None,
        };
        assert_eq!(snapshot.encode(), request);
        assert_eq!(Snapshot::decode(&request), Ok(snapshot.clone()));
        snapshot.items = Some(vec![Item {
            route_version: 1,
            conn_version: 1,
            ..Item::default()
        }]);
        let response = [16, 2, 24, 1, 34, 4, 24, 1, 32, 1];
        assert_eq!(snapshot.encode(), response);
        assert_eq!(Snapshot::decode(&response), Ok(snapshot));
    }

    #[test]
    fn malformed_or_excessive_manifests_are_rejected() {
        let item = [34, 4, 24, 1, 32, 1];
        for message in [
            vec![24, 1],
            item.to_vec(),
            vec![24, 1, 34, 2, 24, 1],
            [[24, 1].as_slice(), &item, &item].concat(),
            [[24, 1, 34, 6, 8, 1, 24, 1, 32, 1].as_slice(), &item].concat(),
        ] {
            assert_eq!(Snapshot::decode(&message), Err(PbError::BadValue(4)));
        }
        let message = [[24, 1].as_slice(), &item.repeat(MAX_ITEMS + 1)].concat();
        assert_eq!(Snapshot::decode(&message), Err(PbError::TooMany(4)));
    }
}
