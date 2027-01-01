//! Entry point for the fuzz target: page records sit behind a CA signature in
//! normal use, so the fuzzer reaches their decoders directly.

use crate::acl::decode_rule;
use crate::members::{decode_members, decode_regions};
use crate::tables::{
    decode_ca_keys, decode_name, decode_relay, decode_revocation, decode_suspension,
    decode_transition,
};
use crate::wire::Reader;
use crate::GraphError;

/// Runs the record decoders for the page kind named by the first byte.
#[doc(hidden)]
pub fn decode_page_records(bytes: &[u8]) -> Result<(), GraphError> {
    let mut body = Reader::new(bytes);
    let (kind, _index, count) = (body.u8()?, body.u16()?, body.u16()?);
    match kind {
        1 => decode_members(&mut body, count).map(drop),
        2 => decode_regions(&mut body, count).map(drop),
        3 => each(count, || decode_relay(&mut body).map(drop)),
        4 => each(count, || decode_rule(&mut body).map(drop)),
        5 => each(count, || decode_revocation(&mut body).map(drop)),
        6 => decode_ca_keys(&mut body, count).map(drop),
        7 => each(count, || decode_transition(&mut body, true).map(drop)),
        8 => each(count, || decode_name(&mut body).map(drop)),
        9 => each(count, || decode_transition(&mut body, false).map(drop)),
        10 => each(count, || decode_suspension(&mut body).map(drop)),
        _ => Err(GraphError::UnknownPageKind),
    }
}

fn each(count: u16, decode: impl FnMut() -> Result<(), GraphError>) -> Result<(), GraphError> {
    std::iter::repeat_with(decode)
        .take(usize::from(count))
        .collect()
}
