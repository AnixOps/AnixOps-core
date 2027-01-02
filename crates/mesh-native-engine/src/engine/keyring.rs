//! The identities of one engine run. A [`mesh_native_host::Host`] borrows
//! them, so they are only ever added.

use std::cell::OnceCell;

use mesh_native_node::LocalIdentity;

#[derive(Default)]
pub struct Keyring {
    first: OnceCell<Box<Entry>>,
}

struct Entry {
    identity: LocalIdentity,
    rest: Keyring,
}

/// The certificate in use and the one still answered: without the latter an
/// identity is another one.
fn certificates(identity: &LocalIdentity) -> (&[u8], Option<&[u8]>) {
    let previous = identity.previous.as_ref();
    (
        identity.current.certificate.as_slice(),
        previous.map(|key| key.certificate.as_slice()),
    )
}

impl Keyring {
    /// The held identity with the certificates of `identity`, which is added if
    /// there is none.
    pub fn keep(&self, identity: LocalIdentity) -> &LocalIdentity {
        let mut ring = self;
        while let Some(entry) = ring.first.get() {
            if certificates(&entry.identity) == certificates(&identity) {
                return &entry.identity;
            }
            ring = &entry.rest;
        }
        let entry = ring.first.get_or_init(|| {
            Box::new(Entry {
                identity,
                rest: Keyring::default(),
            })
        });
        &entry.identity
    }
}
