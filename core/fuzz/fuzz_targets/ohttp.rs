//! Oblivious HTTP parsers (§3.1): the key configuration a client fetches,
//! the binary HTTP request a gateway opens, the answer a client opens, and
//! encapsulated bytes at both ends. Checked: nothing panics; a decoded
//! request or answer re-encodes to one that decodes the same; a chosen key
//! configuration is X-Wing.
#![no_main]
use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use zeconnect::ohttp::{
    Gateway, NPK, PLAIN_LEN, decode_request, decode_response, encapsulate, encode_request, encode_response,
    keys_hash, parse_keys, Op,
};

fn gateway() -> &'static Gateway {
    static G: OnceLock<Gateway> = OnceLock::new();
    G.get_or_init(|| Gateway::from_seed(1, &[7u8; 32]).unwrap())
}

fuzz_target!(|data: &[u8]| {
    if let Ok(cfg) = parse_keys(data) {
        assert_eq!(cfg.pk.len(), NPK);
    }
    let mut plain = data.to_vec();
    plain.resize(PLAIN_LEN, 0);
    if let Ok(r) = decode_request(&plain) {
        let again = encode_request(r.op, &r.id, &r.frame).unwrap();
        assert_eq!(decode_request(&again).unwrap(), r);
    }
    if let Ok((status, body)) = decode_response(&plain) {
        let again = encode_response(status, &body).unwrap();
        assert_eq!(decode_response(&again).unwrap(), (status, body));
    }
    let _ = gateway().open(data);
    let g = gateway();
    if let Ok((_, key)) = encapsulate(g.keys(), &keys_hash(g.keys()), Op::Get, &[0; 16], &[]) {
        let _ = key.open_mailbox(data);
    }
});
