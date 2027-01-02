//! Networks that another engine carries (feature `mesh-native`) beside those
//! in the book: one query is answered from the names of both.

use std::sync::Arc;

use super::NameBook;
use crate::dns::message::Transport;
use crate::dns::{self, Names, Outcome, QueryScope};
use crate::MeshSettings;

/// What such a network claims among the intranet names.
#[derive(Clone)]
pub struct OutsideNames {
    scope: Arc<QueryScope>,
    names: Option<Arc<Names>>,
}

impl OutsideNames {
    /// The configured suffix and ranges, without a name list yet: queries in
    /// them fail rather than go to another resolver. `None` with names off.
    pub fn of(settings: &MeshSettings) -> Option<Self> {
        settings.dns.enabled.then(|| Self {
            scope: Arc::new(QueryScope::new(
                &settings.dns.suffix,
                settings.virtual_subnets(),
            )),
            names: None,
        })
    }

    /// With the list of the running engine.
    pub fn with(&self, names: Option<Arc<Names>>) -> Self {
        Self {
            scope: Arc::clone(&self.scope),
            names: names.filter(|names| names.enabled()),
        }
    }

    /// The suffix and the reverse zones.
    pub fn domains(&self) -> Vec<String> {
        let mut domains = self.scope.domains();
        for domain in self.names.iter().flat_map(|names| names.match_domains()) {
            if !domains.contains(&domain) {
                domains.push(domain);
            }
        }
        domains
    }
}

impl NameBook {
    /// [`Self::answer`] with the networks in `outside` as well.
    pub fn answer_with(
        &self,
        outside: &[OutsideNames],
        message: &[u8],
        transport: Transport,
    ) -> Option<Vec<u8>> {
        let table = self.published_table();
        let lists = outside
            .iter()
            .filter_map(|network| network.names.as_deref());
        let lists: Vec<&Names> = lists.chain(table.names.iter().map(Arc::as_ref)).collect();
        let pending = outside
            .iter()
            .filter(|network| network.names.is_none())
            .map(|network| &*network.scope);
        let pending: Vec<&QueryScope> = pending
            .chain(table.pending.iter().map(Arc::as_ref))
            .collect();
        match dns::answer_from_scopes(&lists, &pending, message, transport) {
            Outcome::Answer(answer) => Some(answer),
            Outcome::NotOurs => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// A query for `name`, type A, recursion desired.
    fn query(name: &str) -> Vec<u8> {
        let mut message = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            message.push(u8::try_from(label.len()).unwrap());
            message.extend_from_slice(label.as_bytes());
        }
        message.extend_from_slice(&[0, 0, 1, 0, 1]);
        message
    }

    #[test]
    fn a_network_without_a_list_fails_its_names_and_no_others() {
        let config: crate::MeshConfig = serde_json::from_value(json!({
            "config_version": 1,
            "network": {"name": "eu", "secret": "s3cr3t", "kind": "managed"},
            "node": {"address": "10.82.0.2/24", "role": "access"},
            "peers": [{"server": "127.0.0.1", "port": 1}],
            "dns": {"enabled": true, "suffix": "mesh.internal"},
        }))
        .unwrap();
        let mut settings = config.validate().unwrap();
        let outside = [OutsideNames::of(&settings).unwrap()];
        assert_eq!(outside[0].domains()[0], "mesh.internal");
        let book = NameBook::default();
        let ask = |name: &str| book.answer_with(&outside, &query(name), Transport::Udp);
        // SERVFAIL.
        assert_eq!(ask("nas.mesh.internal").unwrap()[3] & 0x0f, 2);
        assert!(ask("example.com").is_none());

        settings.dns.enabled = false;
        assert!(OutsideNames::of(&settings).is_none());
    }
}
