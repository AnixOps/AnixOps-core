//! Exercise the envelope parser and compare reassembly with byte-by-byte coverage.

#![no_main]

use std::collections::BTreeMap;

use libfuzzer_sys::fuzz_target;
use mesh_native_core::admission::AdmissionConfig;
use mesh_native_core::fragment::{Carrier, Fragment, MessageKind, ReassemblyPool, Receive};
use mesh_native_core::MonoMs;

type SlotKey = (u8, u32);

#[derive(Clone, Copy, Eq, PartialEq)]
struct Header {
    kind: MessageKind,
    receiver: u32,
    total: usize,
    count: u8,
}

struct Message {
    header: Header,
    opened: u64,
    timeout: u64,
    context: usize,
    pieces: BTreeMap<u8, (usize, Vec<u8>)>,
}

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Dropped,
    Pending,
    Complete(MessageKind, u32, u32, usize, Vec<u8>),
}

#[derive(Default)]
struct Model {
    messages: BTreeMap<SlotKey, Message>,
    unbound: u64,
}

impl Model {
    fn expire(&mut self, now: u64) -> usize {
        let before = self.messages.len();
        self.messages
            .retain(|_, msg| now < msg.opened + msg.timeout);
        before - self.messages.len()
    }

    fn receive(
        &mut self,
        source: u8,
        fragment: &Fragment<'_>,
        now: u64,
        admit: Option<usize>,
        authorize: bool,
        capacity: usize,
    ) -> Outcome {
        self.expire(now);
        let key = (source, fragment.sender_index());
        let index = fragment.frag_idx();
        let header = Header {
            kind: fragment.kind(),
            receiver: fragment.receiver_index(),
            total: fragment.total_len(),
            count: fragment.frag_count(),
        };

        if let Some(existing) = self.messages.get(&key) {
            if index == 0 || !authorize {
                return Outcome::Dropped;
            }
            if existing.header != header {
                self.messages.remove(&key);
                return Outcome::Dropped;
            }
        } else {
            if index != 0 {
                self.unbound += 1;
                return Outcome::Dropped;
            }
            let Some(context) = admit.filter(|_| self.messages.len() < capacity) else {
                return Outcome::Dropped;
            };
            let timeout = match (self.messages.len() + 1) * 100 / capacity {
                0..=49 => 3000,
                50..=74 => 1500,
                _ => 1000,
            };
            self.messages.insert(
                key,
                Message {
                    header,
                    opened: now,
                    timeout,
                    context,
                    pieces: BTreeMap::new(),
                },
            );
        }

        let message = self.messages.get_mut(&key).unwrap();
        let piece = (fragment.frag_offset(), fragment.data().to_vec());
        if message.pieces.get(&index) == Some(&piece) {
            return Outcome::Dropped;
        }
        let repeated_index = message.pieces.insert(index, piece).is_some();
        let complete = message.pieces.len() == usize::from(header.count);
        let context = message.context;
        let expected = assemble(message);
        match (repeated_index, complete, expected) {
            (false, false, Some(_)) => Outcome::Pending,
            (false, true, Some(bytes)) if bytes.iter().all(Option::is_some) => {
                self.messages.remove(&key);
                Outcome::Complete(
                    header.kind,
                    key.1,
                    header.receiver,
                    context,
                    bytes.into_iter().flatten().collect(),
                )
            }
            _ => {
                self.messages.remove(&key);
                Outcome::Dropped
            }
        }
    }
}

fn assemble(message: &Message) -> Option<Vec<Option<u8>>> {
    let mut bytes = vec![None; message.header.total];
    for (start, piece) in message.pieces.values() {
        for (cell, byte) in bytes
            .get_mut(*start..*start + piece.len())?
            .iter_mut()
            .zip(piece)
        {
            if cell.replace(*byte).is_some() {
                return None;
            }
        }
    }
    Some(bytes)
}

fn carrier(mode: u8) -> (Carrier, usize) {
    match mode % 4 {
        0 => (Carrier::Datagram { mtu: 1200 }, 1152),
        1 => (Carrier::Forwarded, 960),
        2 => (Carrier::Datagram { mtu: 739 }, 691),
        _ => (Carrier::Tcp, 2072),
    }
}

fn wire_fragment(command: &[u8], max_data: usize, total: usize) -> Vec<u8> {
    let count = total.div_ceil(max_data);
    let index = usize::from(command[2]) % count;
    let start = index * max_data;
    let mut length = (total - start).min(max_data);
    let mut offset = start;
    let mut declared = total;
    match command[3] % 6 {
        1 => offset = start.saturating_sub(1),
        2 => length = length.saturating_sub(1),
        3 => declared -= 1,
        4 => declared += 1,
        _ => {}
    }
    let mut wire = vec![0; 48 + length];
    wire[..3].copy_from_slice(&[1, index as u8, count as u8]);
    wire[4..8].copy_from_slice(&(u32::from(command[1]) + 1).to_le_bytes());
    wire[12..14].copy_from_slice(&(declared as u16).to_le_bytes());
    wire[14..16].copy_from_slice(&(offset as u16).to_le_bytes());
    for (relative, byte) in wire[16..16 + length].iter_mut().enumerate() {
        *byte = (start + relative) as u8 ^ command[4];
    }
    wire
}

fn check_receive(
    pool: &mut ReassemblyPool<u8, usize>,
    model: &mut Model,
    fragment: Fragment<'_>,
    now: u64,
    context: usize,
    flags: u8,
    capacity: usize,
) {
    let source = flags & 7;
    let admit = (flags & 0x08 == 0).then_some(context);
    let authorize = flags & 0x10 == 0;
    let mut expected = None;
    // The pool receives the caller's authentication result. These
    // fragments are synthetic and supply that result through the callback.
    let authenticated = fragment.authenticate(|parsed| {
        if flags & 0x20 != 0 {
            return false;
        }
        expected = Some(model.receive(source, parsed, now, admit, authorize, capacity));
        true
    });
    assert_eq!(authenticated.is_some(), expected.is_some());
    if let Some(authenticated) = authenticated {
        let observed = match pool.receive(
            source,
            authenticated,
            MonoMs(now),
            |_, _, _| admit,
            |_, _| authorize,
        ) {
            Receive::Dropped => Outcome::Dropped,
            Receive::Pending => Outcome::Pending,
            Receive::Complete(msg) => Outcome::Complete(
                msg.kind,
                msg.sender_index,
                msg.receiver_index,
                msg.context,
                msg.data.to_vec(),
            ),
        };
        assert_eq!(Some(observed), expected);
    }
}

fn check_reassembly(input: &[u8]) {
    let Some((&mode, commands)) = input.split_first() else {
        return;
    };
    let (carrier, max_data) = carrier(mode);
    let (platform, capacity) = match (mode / 4) % 4 {
        0 => (AdmissionConfig::IOS, 8),
        1 => (AdmissionConfig::ANDROID, 16),
        2 => (AdmissionConfig::OPENWRT, 32),
        _ => (AdmissionConfig::DESKTOP, 64),
    };
    let total = 1530 + usize::from(mode);
    let mut pool = ReassemblyPool::new(platform);
    let mut model = Model::default();
    let mut now = 0;
    for (context, command) in commands.chunks_exact(6).take(128).enumerate() {
        now += u64::from(command[5]) * 16;
        if command[0] & 0x80 != 0 {
            assert_eq!(pool.expire(MonoMs(now)), model.expire(now));
        } else {
            let wire = wire_fragment(command, max_data, total);
            let parsed = Fragment::parse(&wire, carrier);
            if matches!(command[3] % 6, 0 | 5) {
                assert!(parsed.is_some(), "valid synthetic fragment was rejected");
            }
            if let Some(parsed) = parsed {
                check_receive(
                    &mut pool, &mut model, parsed, now, context, command[0], capacity,
                );
            }
        }
        let active = pool.active().count();
        assert!(active <= capacity);
        assert_eq!(active, model.messages.len());
        assert_eq!(pool.unbound_tail_drops(), model.unbound);
    }
}

fuzz_target!(|input: &[u8]| {
    let mtu = input
        .last_chunk::<2>()
        .map_or(0, |bytes| usize::from(u16::from_le_bytes(*bytes)));
    for carrier in [
        Carrier::Datagram { mtu },
        Carrier::Datagram { mtu: 1200 },
        Carrier::Forwarded,
        Carrier::Tcp,
    ] {
        if let Some(parsed) = Fragment::parse(input, carrier) {
            assert_eq!(parsed.wire(), input);
            assert!(parsed.frag_idx() < parsed.frag_count());
            assert!((1..=3).contains(&parsed.frag_count()));
            assert!(!parsed.data().is_empty());
            assert!(parsed.frag_offset() + parsed.data().len() <= parsed.total_len());
        }
    }
    check_reassembly(input);
});
