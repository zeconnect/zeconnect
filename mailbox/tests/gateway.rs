//! handle_http (docs/CONNECT.md §3.1; RFC 9458 §5.2, §5.3): what the gateway
//! answers unprotected, what it answers sealed, and what it serves.
use std::time::{Duration, Instant};

use zeconnect::crypto::OsEntropy;
use zeconnect::ohttp::{
    GATEWAY_PATH, Gateway, Op, PLAIN_LEN, Suite, encapsulate, encode_request, keys_hash, parse_keys, seal_request,
};
use zeconnect_mailbox::{FRAME_LEN, HttpAnswer, Store, handle_http};

fn setup() -> (Store, Gateway) {
    (Store::new(10, Duration::from_secs(60)), Gateway::from_seed(1, &[3u8; 32]).unwrap())
}

fn post(s: &Store, g: &Gateway, ct: Option<&str>, body: &[u8]) -> HttpAnswer {
    handle_http(s, g, "POST", GATEWAY_PATH, ct, body, Instant::now(), &mut OsEntropy)
}

const REQ: Option<&str> = Some("message/ohttp-req");

#[test]
fn get_serves_the_key_configuration() {
    let (s, g) = setup();
    let a = handle_http(&s, &g, "GET", GATEWAY_PATH, None, &[], Instant::now(), &mut OsEntropy);
    assert_eq!((a.status, a.content_type), (200, "application/ohttp-keys"));
    assert_eq!(a.body, g.keys());
    assert!(parse_keys(&a.body).is_ok());
}

#[test]
fn a_sealed_put_then_get() {
    let (s, g) = setup();
    let hash = keys_hash(g.keys());
    let id = [5u8; 16];
    let frame = vec![7u8; FRAME_LEN];
    let (req, key) = encapsulate(g.keys(), &hash, Op::Put, &id, &frame).unwrap();
    let a = post(&s, &g, REQ, &req);
    assert_eq!((a.status, a.content_type), (200, "message/ohttp-res"));
    assert_eq!(key.open_mailbox(&a.body).unwrap(), (201, vec![]));
    let (req, key) = encapsulate(g.keys(), &hash, Op::Get, &id, &[]).unwrap();
    assert_eq!(key.open_mailbox(&post(&s, &g, REQ, &req).body).unwrap(), (200, frame));
}

#[test]
fn content_type_is_a_case_insensitive_media_type() {
    let (s, g) = setup();
    let hash = keys_hash(g.keys());
    for ct in ["message/ohttp-req", "Message/OHTTP-Req", "message/ohttp-req; x=1", " message/ohttp-req "] {
        let (req, key) = encapsulate(g.keys(), &hash, Op::Get, &[1; 16], &[]).unwrap();
        let a = post(&s, &g, Some(ct), &req);
        assert_eq!(a.status, 200, "{ct}");
        assert_eq!(key.open_mailbox(&a.body).unwrap().0, 404);
    }
    let (req, _) = encapsulate(g.keys(), &hash, Op::Get, &[1; 16], &[]).unwrap();
    for ct in [None, Some("application/octet-stream"), Some("message/ohttp-res"), Some("message/ohttp-reqx")] {
        assert_eq!(post(&s, &g, ct, &req).status, 415, "{ct:?}");
    }
}

#[test]
fn unopened_requests_are_answered_unprotected() {
    let (s, g) = setup();
    let other = Gateway::from_seed(2, &[4u8; 32]).unwrap();
    // another key id: 400 with the RFC 9458 §5.3 problem type
    let (req, _) = encapsulate(other.keys(), &keys_hash(other.keys()), Op::Get, &[1; 16], &[]).unwrap();
    let a = post(&s, &g, REQ, &req);
    assert_eq!((a.status, a.content_type), (400, "application/problem+json"));
    assert!(String::from_utf8(a.body).unwrap().contains("#ohttp-key"));
    // same key id, another key: does not decrypt
    let same_id = Gateway::from_seed(1, &[4u8; 32]).unwrap();
    let (req, _) = encapsulate(same_id.keys(), &keys_hash(same_id.keys()), Op::Get, &[1; 16], &[]).unwrap();
    assert_eq!(post(&s, &g, REQ, &req).status, 400);
    // empty, short, long
    let (req, _) = encapsulate(g.keys(), &keys_hash(g.keys()), Op::Get, &[1; 16], &[]).unwrap();
    for body in [vec![], req[..req.len() - 1].to_vec(), [req.clone(), vec![0]].concat()] {
        let a = post(&s, &g, REQ, &body);
        assert_eq!((a.status, a.content_type), (400, "text/plain"), "len {}", body.len());
    }
}

#[test]
fn opened_but_malformed_is_answered_sealed() {
    let (s, g) = setup();
    let cfg = parse_keys(g.keys()).unwrap();
    let mut plain = encode_request(Op::Get, &[1; 16], &[]).unwrap();
    plain[PLAIN_LEN - 1] = 1;
    let (req, key) = seal_request(Suite::MAILBOX, &cfg, &plain).unwrap();
    let a = post(&s, &g, REQ, &req);
    assert_eq!((a.status, a.content_type), (200, "message/ohttp-res"));
    assert_eq!(key.open_mailbox(&a.body).unwrap(), (400, vec![]));
}

#[test]
fn other_paths_and_methods() {
    let (s, g) = setup();
    let now = Instant::now();
    for path in ["/", "/m/00112233445566778899aabbccddeeff", "/.well-known/ohttp-gateway/", "/.well-known/ohttp-gateway?x"] {
        assert_eq!(handle_http(&s, &g, "GET", path, None, &[], now, &mut OsEntropy).status, 404, "{path}");
    }
    for m in ["PUT", "DELETE", "HEAD"] {
        assert_eq!(handle_http(&s, &g, m, GATEWAY_PATH, REQ, &[], now, &mut OsEntropy).status, 405, "{m}");
    }
}

/// Reads a purposes list as payjoin-mailroom's relay does (rust-payjoin
/// 7515d488, ohttp_relay/gateway_prober.rs `parse_alpn_encoded`): a u16
/// count of entries, each a u8 length and its bytes, and nothing after.
fn read_purposes(mut b: &[u8]) -> Option<Vec<Vec<u8>>> {
    let (n, rest) = b.split_first_chunk::<2>()?;
    b = rest;
    let mut out = Vec::new();
    for _ in 0..u16::from_be_bytes(*n) {
        let (len, rest) = b.split_first()?;
        let (entry, rest) = rest.split_at_checked(usize::from(*len))?;
        out.push(entry.to_vec());
        b = rest;
    }
    b.is_empty().then_some(out)
}

#[test]
fn the_purposes_answer_reads_as_deployed_relays_read_it() {
    // the answer https://pj.bobspacebkk.com gives, as the reader's control
    let bip77 = b"\x00\x01\x2aBIP77 454403bb-9f7b-4385-b31f-acd2dae20b7e";
    assert_eq!(read_purposes(bip77).unwrap(), [b"BIP77 454403bb-9f7b-4385-b31f-acd2dae20b7e".to_vec()]);
    // a list that opens with its length in bytes is refused by them
    let mut by_bytes = bip77.to_vec();
    by_bytes[1] = 43;
    assert_eq!(read_purposes(&by_bytes), None);

    let (s, g) = setup();
    let url = format!("{GATEWAY_PATH}?allowed_purposes");
    let a = handle_http(&s, &g, "GET", &url, None, &[], Instant::now(), &mut OsEntropy);
    assert_eq!((a.status, a.content_type, a.body.len()), (200, "application/x-ohttp-allowed-purposes", 49));
    assert_eq!(read_purposes(&a.body).unwrap(), [zeconnect_mailbox::PURPOSE.as_bytes().to_vec()]);
    // only GET, and only that query
    for (m, q) in [("POST", "?allowed_purposes"), ("GET", "?allowed_purposes="), ("GET", "?allowed_purposesx"), ("GET", "/?allowed_purposes")] {
        let path = format!("{GATEWAY_PATH}{q}");
        assert_eq!(handle_http(&s, &g, m, &path, REQ, &[], Instant::now(), &mut OsEntropy).status, 404, "{m} {q}");
    }
}

#[test]
fn a_gateway_that_admits_one_relay_does_not_open_itself_to_all() {
    for (relay_key, purposes, post) in [(None, 200, 400), (Some([7u8; 32]), 404, 403)] {
        let (s, g) = setup();
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}{GATEWAY_PATH}", l.local_addr().unwrap());
        std::thread::spawn(move || {
            zeconnect_mailbox::serve_admitting(l, zeconnect_mailbox::http::LIMITS, s.into(), g.into(), relay_key)
        });
        let agent: ureq::Agent = ureq::Agent::config_builder().http_status_as_error(false).build().into();
        let get = |u: &str| agent.get(u).call().unwrap().status().as_u16();
        assert_eq!(get(&format!("{url}?allowed_purposes")), purposes);
        assert_eq!(get(&url), 200, "the key configuration is answered to anybody");
        let r = agent.post(&url).header("Content-Type", "message/ohttp-req").send(&b"x"[..]).unwrap();
        assert_eq!(r.status().as_u16(), post);
    }
}
