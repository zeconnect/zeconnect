//! The two binaries together: a mailbox client posts to zeconnect-ohttp-relay,
//! which forwards to zeconnect-mailbox's gateway (docs/CONNECT.md §3.1).
use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use zeconnect::ohttp::{GATEWAY_PATH, Op, encapsulate, keys_hash};

mod support;

struct Kill(Child);
impl Drop for Kill {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn through_the_relay_and_a_persisted_key() {
    let dir = std::env::temp_dir().join(format!("zc-relay-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let seed = dir.join("gateway.seed");
    let _ = std::fs::remove_file(&seed);
    let start_mailbox = || {
        let mut mailbox = Command::new(env!("CARGO_BIN_EXE_zeconnect-mailbox"));
        let args = ["127.0.0.1:0".to_owned(), "--seed-file".into(), seed.display().to_string()];
        let (mut c, mp) = support::bound(mailbox.args(args).stdout(Stdio::piped()));
        let mut line = String::new();
        BufReader::new(c.stdout.take().unwrap()).read_line(&mut line).unwrap();
        let printed = line
            .trim()
            .strip_prefix("keys_hash ")
            .unwrap_or_else(|| panic!("mailbox on {mp} printed no keys_hash: {line:?}"));
        (Kill(c), printed.to_owned(), mp)
    };
    let (mailbox, printed, mp) = start_mailbox();
    let gateway = format!("http://127.0.0.1:{mp}{GATEWAY_PATH}");
    let mut relay = Command::new(env!("CARGO_BIN_EXE_zeconnect-ohttp-relay"));
    let (relay, rp) = support::bound(relay.args(["127.0.0.1:0".to_owned(), gateway.clone()]));
    let _relay = Kill(relay);
    let agent: ureq::Agent = ureq::Agent::config_builder().http_status_as_error(false).build().into();
    let keys = agent.get(&gateway).call().unwrap().body_mut().read_to_vec().unwrap();
    let hash = keys_hash(&keys);
    let hex: String = hash.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(hex, printed, "printed keys_hash is the served configuration's");
    let relay = format!("http://127.0.0.1:{rp}/");
    let call = |op, id: &[u8; 16], frame: &[u8]| {
        let (req, key) = encapsulate(&keys, &hash, op, id, frame).unwrap();
        let mut r = agent.post(&relay).header("Content-Type", "message/ohttp-req").send(&req[..]).unwrap();
        assert_eq!(r.status().as_u16(), 200);
        assert_eq!(r.headers().get("content-type").unwrap(), "message/ohttp-res");
        key.open_mailbox(&r.body_mut().read_to_vec().unwrap()).unwrap()
    };
    let id = [0x44u8; 16];
    assert_eq!(call(Op::Put, &id, &vec![1u8; 4096]).0, 201);
    assert_eq!(call(Op::Get, &id, &[]), (200, vec![1u8; 4096]));
    // one byte past an encapsulated request is refused, by the relay's read
    // and by the gateway's, not cut back to a request that opens
    let (mut long, _) = encapsulate(&keys, &hash, Op::Get, &id, &[]).unwrap();
    long.push(0);
    for url in [&relay, &gateway] {
        let r = agent.post(url).header("Content-Type", "message/ohttp-req").send(&long[..]).unwrap();
        assert_eq!(r.status().as_u16(), 400, "{url}");
        assert_eq!(r.headers().get("content-type").unwrap(), "text/plain", "{url}");
    }
    // a request of the right length under no known key: the gateway's problem
    // document comes back through the relay with its type
    let zeros = vec![0u8; zeconnect::ohttp::ENC_REQUEST_LEN];
    let r = agent.post(&relay).header("Content-Type", "message/ohttp-req").send(&zeros[..]).unwrap();
    assert_eq!(r.status().as_u16(), 400);
    assert_eq!(r.headers().get("content-type").unwrap(), "application/problem+json");
    // an empty body is the relay's own refusal, never forwarded
    assert_eq!(agent.post(&relay).send(&b""[..]).unwrap().status().as_u16(), 400);
    // GET / is the gateway's key configuration, byte for byte
    let mut r = agent.get(&relay).call().unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(r.headers().get("content-type").unwrap(), "application/ohttp-keys");
    assert_eq!(r.body_mut().read_to_vec().unwrap(), keys);
    // the relay refuses other paths and methods
    for path in ["x", "?allowed_purposes", ".well-known/ohttp-gateway"] {
        assert_eq!(agent.get(&format!("{relay}{path}")).call().unwrap().status().as_u16(), 404, "{path}");
    }
    assert_eq!(agent.put(&relay).send(&b"a"[..]).unwrap().status().as_u16(), 404);
    assert_eq!(agent.post(&format!("{relay}x")).send(&b"a"[..]).unwrap().status().as_u16(), 404);
    // seed file: 32 bytes, mode 0600; a restart serves the same key
    use std::os::unix::fs::PermissionsExt;
    let meta = std::fs::metadata(&seed).unwrap();
    assert_eq!((meta.len(), meta.permissions().mode() & 0o777), (32, 0o600));
    drop(mailbox);
    let (_mailbox, printed2, _) = start_mailbox();
    assert_eq!(printed2, printed);
    let _ = std::fs::remove_dir_all(&dir);
}

fn exit_with_seed(seed: &std::path::Path) -> (Option<i32>, String) {
    exit_with(&["127.0.0.1:0", "--seed-file", &seed.display().to_string()])
}

#[test]
fn a_seed_file_of_another_length_is_refused() {
    let dir = std::env::temp_dir().join(format!("zc-seed-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    for n in [0usize, 5, 31, 33] {
        let p = dir.join(format!("s{n}"));
        std::fs::write(&p, vec![1u8; n]).unwrap();
        let (code, err) = exit_with_seed(&p);
        assert_eq!(code, Some(2), "{n} bytes");
        assert!(err.contains("exactly 32 bytes"), "{err}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_seed_file_that_cannot_be_created_is_refused() {
    let p = std::env::temp_dir().join(format!("zc-no-such-dir-{}", std::process::id())).join("seed");
    let (code, err) = exit_with_seed(&p);
    assert_eq!(code, Some(2));
    assert!(err.contains("cannot create"), "{err}");
}

/// Runs the mailbox with `args` and returns its exit code and stderr; one
/// still running after 10 s is killed and reads as no exit code.
fn exit_with(args: &[&str]) -> (Option<i32>, String) {
    let mut c = Command::new(env!("CARGO_BIN_EXE_zeconnect-mailbox"))
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    for _ in 0..200 {
        if let Some(status) = c.try_wait().unwrap() {
            let mut err = String::new();
            std::io::Read::read_to_string(&mut c.stderr.take().unwrap(), &mut err).unwrap();
            return (status.code(), err);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = c.kill();
    let _ = c.wait();
    (None, "still running".to_owned())
}

#[test]
fn retention_must_be_seconds_of_at_least_resend() {
    let addr = "127.0.0.1:0".to_owned();
    let below = (zeconnect::session::REKEY_RESEND_SECS - 1).to_string();
    for bad in ["0", "-1", "x", "", "1", below.as_str()] {
        let (code, err) = exit_with(&[&addr, "--retention-secs", bad]);
        assert_eq!(code, Some(2), "{bad:?}");
        assert!(err.contains("--retention-secs needs"), "{bad:?}: {err}");
    }
}

/// Starts the mailbox with `args` after its address and returns it with the
/// key configuration it serves.
fn started(args: &[&str]) -> (Kill, Vec<u8>) {
    let (k, keys, _) = started_on(args);
    (k, keys)
}

/// [`started`], with the port it listens on: one the OS chose, which the
/// mailbox names once it holds it.
fn started_on(args: &[&str]) -> (Kill, Vec<u8>, u16) {
    let mut mailbox = Command::new(env!("CARGO_BIN_EXE_zeconnect-mailbox"));
    let (mut c, port) = support::bound(mailbox.arg("127.0.0.1:0").args(args).stdout(Stdio::piped()));
    let mut line = String::new();
    BufReader::new(c.stdout.take().unwrap()).read_line(&mut line).unwrap();
    let c = Kill(c);
    assert!(line.starts_with("keys_hash "), "mailbox on {port} printed no keys_hash: {line:?}");
    let agent: ureq::Agent = ureq::Agent::config_builder().http_status_as_error(false).build().into();
    let keys =
        agent.get(&format!("http://127.0.0.1:{port}{GATEWAY_PATH}")).call().unwrap().body_mut().read_to_vec().unwrap();
    (c, keys, port)
}

#[test]
fn max_frames_and_a_store_file_are_used() {
    let dir = std::env::temp_dir().join(format!("zc-storefile-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("frames");
    let p = path.display().to_string();
    let (_m, _, port) = started_on(&["--max-frames", "1", "--store-file", &p]);
    let c = support::Client::new(&format!("http://127.0.0.1:{port}"));
    let frame = vec![7u8; zeconnect_mailbox::FRAME_LEN];
    assert_eq!(c.call(Op::Put, &[1; 16], &frame).0, 201);
    assert_eq!(c.call(Op::Put, &[2; 16], &frame).0, 503, "one past --max-frames");
    assert_eq!(std::fs::metadata(&path).unwrap().len(), (zeconnect_mailbox::HEADER_LEN + zeconnect_mailbox::SLOT_LEN) as u64);
    assert_eq!(c.call(Op::Get, &[1; 16], &[]), (200, frame));
    // without --store-file nothing is written there, and the default holds more than one
    drop(_m);
    std::fs::remove_file(&path).unwrap();
    let (_m2, _, port2) = started_on(&[]);
    let c2 = support::Client::new(&format!("http://127.0.0.1:{port2}"));
    for i in 0..3u8 {
        assert_eq!(c2.call(Op::Put, &[i; 16], &vec![i; zeconnect_mailbox::FRAME_LEN]).0, 201);
    }
    assert!(!path.exists());
    // --max-frames holds in memory too
    let (_m3, _, port3) = started_on(&["--max-frames", "2"]);
    let c3 = support::Client::new(&format!("http://127.0.0.1:{port3}"));
    let statuses: Vec<u16> = (0..3u8).map(|i| c3.call(Op::Put, &[i; 16], &vec![i; zeconnect_mailbox::FRAME_LEN]).0).collect();
    assert_eq!(statuses, [201, 201, 503]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn max_frames_must_fit_a_slot_number_and_the_store_file_must_open() {
    let addr = "127.0.0.1:0".to_owned();
    for bad in ["0", "-1", "x", "", "4294967296"] {
        let (code, err) = exit_with(&[&addr, "--max-frames", bad]);
        assert_eq!(code, Some(2), "{bad:?}");
        assert!(err.contains("--max-frames needs 1..=4294967295"), "{bad:?}: {err}");
    }
    let (_m, _, _) = started_on(&["--max-frames", "4294967295"]);
    let missing = std::env::temp_dir().join(format!("zc-no-dir-{}", std::process::id())).join("frames");
    let (code, err) = exit_with(&[&addr, "--store-file", &missing.display().to_string()]);
    assert_eq!(code, Some(2));
    assert!(err.contains("cannot open"), "{err}");
    let (code, err) = exit_with(&[&addr, "--store-file"]);
    assert_eq!(code, Some(2));
    assert!(err.contains("--store-file needs a path"), "{err}");
}

#[test]
fn a_retention_of_resend_or_more_starts() {
    let resend = zeconnect::session::REKEY_RESEND_SECS.to_string();
    let (_m, keys) = started(&["--retention-secs", &resend]);
    assert!(!keys.is_empty());
    let (_m, keys) = started(&["--retention-secs", "2592000"]);
    assert!(!keys.is_empty());
}

/// A server that exits before it listens fails the test with what it said,
/// rather than leaving it waiting for a port.
#[test]
#[should_panic(expected = "exited before it listened: \"--key-id needs")]
fn a_server_that_never_listens_is_reported() {
    let mut mailbox = Command::new(env!("CARGO_BIN_EXE_zeconnect-mailbox"));
    let _ = support::bound(mailbox.args(["127.0.0.1:0", "--key-id", "256"]).stdout(Stdio::null()));
}

#[test]
fn the_key_id_given_is_the_configuration_served() {
    // application/ohttp-keys: a 2-byte length, then the configuration,
    // which begins with its key id (RFC 9458 §3; core/src/ohttp.rs from_seed).
    assert_eq!(started(&["--key-id", "7"]).1[2], 7);
    assert_eq!(started(&[]).1[2], 1, "the default key id");
    let (code, err) = exit_with(&["127.0.0.1:0", "--key-id", "256"]);
    assert_eq!(code, Some(2));
    assert!(err.contains("--key-id needs"), "{err}");
}

#[test]
fn a_seed_path_that_cannot_be_read_is_refused_not_overwritten() {
    let dir = std::env::temp_dir().join(format!("zc-seed-dir-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (code, err) = exit_with_seed(&dir);
    assert_eq!(code, Some(2));
    assert!(err.contains("cannot read"), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A gateway stand-in that answers each POST with the request's own
/// Content-Type (none when the request had none), so the relay's mapping of
/// the gateway's answer type is seen whole.
fn echo_type_gateway() -> u16 {
    use std::io::{Read, Write};
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            let mut head = Vec::new();
            let mut b = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") && s.read(&mut b).unwrap() == 1 {
                head.push(b[0]);
            }
            let head = String::from_utf8_lossy(&head).to_ascii_lowercase();
            let field = |name: &str| head.lines().find_map(|l| l.strip_prefix(name).map(|v| v.trim().to_owned()));
            let n: usize = field("content-length:").and_then(|v| v.parse().ok()).unwrap_or(0);
            let mut body = vec![0u8; n];
            s.read_exact(&mut body).unwrap();
            // The answer's type is the request body; "none" sends no type.
            let asked = String::from_utf8_lossy(&body).into_owned();
            let ct = Some(asked).filter(|v| v != "none").map(|v| format!("Content-Type: {v}\r\n")).unwrap_or_default();
            let _ = s.write_all(format!("HTTP/1.1 200 OK\r\n{ct}Content-Length: 2\r\nConnection: close\r\n\r\nok").as_bytes());
        }
    });
    port
}

#[test]
fn the_relay_answers_with_the_gateway_type_or_octet_stream() {
    let gp = echo_type_gateway();
    let mut relay = Command::new(env!("CARGO_BIN_EXE_zeconnect-ohttp-relay"));
    let (relay, rp) = support::bound(relay.args(["127.0.0.1:0".to_owned(), format!("http://127.0.0.1:{gp}{GATEWAY_PATH}")]));
    let _relay = Kill(relay);
    let agent: ureq::Agent = ureq::Agent::config_builder().http_status_as_error(false).build().into();
    let relay = format!("http://127.0.0.1:{rp}/");
    for (sent, answered) in [
        ("message/ohttp-res", "message/ohttp-res"),
        ("Message/OHTTP-Res; charset=binary", "message/ohttp-res"),
        ("application/problem+json", "application/problem+json"),
        ("text/plain", "text/plain"),
        ("text/plain;charset=utf-8", "text/plain"),
        ("application/ohttp-keys", "application/ohttp-keys"),
        ("text/html", "application/octet-stream"),
        ("message/ohttp-resx", "application/octet-stream"),
    ] {
        let mut r = agent.post(&relay).header("Content-Type", "message/ohttp-req").send(sent.as_bytes()).unwrap();
        assert_eq!(r.status().as_u16(), 200, "{sent}");
        assert_eq!(r.headers().get("content-type").unwrap(), answered, "{sent}");
        assert_eq!(r.body_mut().read_to_vec().unwrap(), b"ok", "{sent}");
    }
    // a gateway answer with no type is text/plain
    let r = agent.post(&relay).header("Content-Type", "message/ohttp-req").send(&b"none"[..]).unwrap();
    assert_eq!(r.headers().get("content-type").unwrap(), "text/plain");
}

/// With `--store-key-file` a frame PUT before a restart is served after it;
/// a missing key file is created (32 bytes, mode 0600) and empties the
/// store file; a store file under another key stops the start and is left
/// as it is; without `--store-file` the key file is refused.
#[test]
fn a_store_key_file_keeps_frames_across_a_restart() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("zc-storekey-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (store, key) = (dir.join("frames").display().to_string(), dir.join("store.key"));
    let k = key.display().to_string();
    let frame = vec![7u8; zeconnect_mailbox::FRAME_LEN];
    {
        let (_m, _, port) = started_on(&["--store-file", &store, "--store-key-file", &k]);
        let c = support::Client::new(&format!("http://127.0.0.1:{port}"));
        assert_eq!(c.call(Op::Put, &[1; 16], &frame).0, 201);
        assert_eq!(c.call(Op::Put, &[2; 16], &frame).0, 201);
        assert_eq!(c.call(Op::Delete, &[2; 16], &[]).0, 204);
    }
    let meta = std::fs::metadata(&key).unwrap();
    assert_eq!((meta.len(), meta.permissions().mode() & 0o777), (32, 0o600));
    let kept = std::fs::read(&key).unwrap();
    {
        let (_m, _, port) = started_on(&["--store-file", &store, "--store-key-file", &k]);
        let c = support::Client::new(&format!("http://127.0.0.1:{port}"));
        assert_eq!(c.call(Op::Get, &[1; 16], &[]), (200, frame.clone()), "held across the restart");
        assert_eq!(c.call(Op::Get, &[2; 16], &[]).0, 404, "deleted before it");
        assert_eq!(c.call(Op::Put, &[1; 16], &frame).0, 409);
    }
    assert_eq!(std::fs::read(&key).unwrap(), kept, "the key file is not rewritten");
    // without the key file the store is emptied at start, as before
    {
        let (_m, _, port) = started_on(&["--store-file", &store]);
        let c = support::Client::new(&format!("http://127.0.0.1:{port}"));
        assert_eq!(c.call(Op::Get, &[1; 16], &[]).0, 404);
        assert_eq!(c.call(Op::Put, &[3; 16], &frame).0, 201);
    }
    // that file was sealed under a key held only in memory: the kept key refuses it
    let before = std::fs::read(&store).unwrap();
    let addr = "127.0.0.1:0".to_owned();
    let (code, err) = exit_with(&[&addr, "--store-file", &store, "--store-key-file", &k]);
    assert_eq!(code, Some(2));
    assert!(err.contains("written under another key"), "{err}");
    assert_eq!(std::fs::read(&store).unwrap(), before, "left as it is");
    // a new key file empties the store file and starts
    let k2 = dir.join("store2.key").display().to_string();
    {
        let (_m, _, port) = started_on(&["--store-file", &store, "--store-key-file", &k2]);
        let c = support::Client::new(&format!("http://127.0.0.1:{port}"));
        assert_eq!(c.call(Op::Get, &[3; 16], &[]).0, 404);
    }
    assert_eq!(std::fs::metadata(&store).unwrap().len(), zeconnect_mailbox::HEADER_LEN as u64);
    for bad in [5usize, 33] {
        std::fs::write(&key, vec![1u8; bad]).unwrap();
        let (code, err) = exit_with(&[&addr, "--store-file", &store, "--store-key-file", &k]);
        assert_eq!(code, Some(2), "{bad} bytes");
        assert!(err.contains("store key file must hold exactly 32 bytes"), "{err}");
    }
    let (code, err) = exit_with(&[&addr, "--store-key-file", &k2]);
    assert_eq!(code, Some(2));
    assert!(err.contains("--store-key-file needs --store-file"), "{err}");
    let (code, err) = exit_with(&[&addr, "--store-file", &store, "--store-key-file"]);
    assert_eq!(code, Some(2));
    assert!(err.contains("--store-key-file needs a path"), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A store file cut inside its header, emptied or removed while its key
/// file exists starts an empty store that serves, and is said on stderr. A
/// first start, a restart over a whole file, and a start under a new key
/// say nothing.
#[test]
fn a_store_file_cut_inside_its_header_is_said_aloud() {
    let dir = std::env::temp_dir().join(format!("zc-storecut-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (store, key) = (dir.join("frames"), dir.join("store.key"));
    let args = ["--store-file", &store.display().to_string(), "--store-key-file", &key.display().to_string()];
    let frame = vec![7u8; zeconnect_mailbox::FRAME_LEN];
    // What a start says before it listens, once it holds a frame it was given.
    let start = |what: &str| {
        let mut mailbox = Command::new(env!("CARGO_BIN_EXE_zeconnect-mailbox"));
        let (c, port, said) = support::bound_after(mailbox.arg("127.0.0.1:0").args(args).stdout(Stdio::null()));
        let _m = Kill(c);
        let c = support::Client::new(&format!("http://127.0.0.1:{port}"));
        assert!([201, 409].contains(&c.call(Op::Put, &[1; 16], &frame).0), "{what}: serves");
        assert_eq!(c.call(Op::Get, &[1; 16], &[]), (200, frame.clone()), "{what}: serves");
        said
    };
    assert_eq!(start("first start"), "");
    assert_eq!(start("restart"), "");
    let whole = std::fs::read(&store).unwrap();
    for n in [zeconnect_mailbox::HEADER_LEN - 1, 16, 1, 0] {
        std::fs::write(&store, &whole[..n]).unwrap();
        let said = start("cut");
        let was = if n == 0 { "was missing or empty".to_owned() } else { format!("header ({n} of 32 bytes)") };
        assert!(said.starts_with("warning: ") && said.contains(&was) && said.contains("is lost"), "{n} bytes: {said:?}");
        assert_eq!(start("restart after the cut"), "", "{n} bytes: said once");
    }
    std::fs::remove_file(&store).unwrap();
    assert!(start("removed").contains("was missing or empty"));
    // a new key starts a new store: nothing was kept to lose
    std::fs::write(&store, &whole[..10]).unwrap();
    std::fs::remove_file(&key).unwrap();
    assert_eq!(start("new key"), "");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A gateway that answers every request with `status` and a Location to
/// `target`, counting the requests `target` receives.
fn redirecting_gateway(status: u16, target: &str) -> u16 {
    use std::io::{Read, Write};
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let target = target.to_owned();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            let mut head = Vec::new();
            let mut b = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") && s.read(&mut b).unwrap() == 1 {
                head.push(b[0]);
            }
            let _ = s.write_all(
                format!("HTTP/1.1 {status} Moved\r\nLocation: {target}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            );
        }
    });
    port
}

/// Answers 200 "INTERNAL" to anything, counting what it is asked.
fn internal_service() -> (u16, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    use std::io::{Read, Write};
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let h = hits.clone();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            h.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf);
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nINTERNAL");
        }
    });
    (port, hits)
}

#[test]
fn the_relay_follows_no_redirect_from_the_gateway() {
    let (ip, hits) = internal_service();
    let agent: ureq::Agent = ureq::Agent::config_builder().http_status_as_error(false).build().into();
    for status in [301u16, 302, 303, 307, 308] {
        let gp = redirecting_gateway(status, &format!("http://127.0.0.1:{ip}/latest/meta-data"));
        let mut relay = Command::new(env!("CARGO_BIN_EXE_zeconnect-ohttp-relay"));
        let (relay, rp) = support::bound(relay.args(["127.0.0.1:0".to_owned(), format!("http://127.0.0.1:{gp}{GATEWAY_PATH}")]));
        let _relay = Kill(relay);
        let mut r = agent
            .post(&format!("http://127.0.0.1:{rp}/"))
            .header("Content-Type", "message/ohttp-req")
            .send(&b"a"[..])
            .unwrap();
        assert_eq!(r.status().as_u16(), 502, "{status}");
        assert!(r.headers().get("location").is_none(), "{status}");
        assert_ne!(r.body_mut().read_to_vec().unwrap(), b"INTERNAL", "{status}");
    }
    assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 0, "the internal service was never reached");
    // honest: a gateway answering 200 is still relayed
    let gp = echo_type_gateway();
    let mut relay = Command::new(env!("CARGO_BIN_EXE_zeconnect-ohttp-relay"));
    let (relay, rp) = support::bound(relay.args(["127.0.0.1:0".to_owned(), format!("http://127.0.0.1:{gp}{GATEWAY_PATH}")]));
    let _relay = Kill(relay);
    let r = agent
        .post(&format!("http://127.0.0.1:{rp}/"))
        .header("Content-Type", "message/ohttp-req")
        .send(&b"message/ohttp-res"[..])
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
}

#[test]
fn with_a_relay_key_only_the_relay_reaches_the_store() {
    let dir = std::env::temp_dir().join(format!("zc-relay-key-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let key_file = dir.join("relay.key");
    let _ = std::fs::remove_file(&key_file);
    let mut mailbox = Command::new(env!("CARGO_BIN_EXE_zeconnect-mailbox"));
    let args = ["127.0.0.1:0".to_owned(), "--relay-key-file".into(), key_file.display().to_string()];
    let (mut c, mp) = support::bound(mailbox.args(args).stdout(Stdio::piped()));
    let mut line = String::new();
    BufReader::new(c.stdout.take().unwrap()).read_line(&mut line).unwrap();
    let _mailbox = Kill(c);
    let key = std::fs::read(&key_file).unwrap();
    assert_eq!(key.len(), 32, "the mailbox made the key file");
    let gateway = format!("http://127.0.0.1:{mp}{GATEWAY_PATH}");
    let relay_with = |key: Option<&std::path::Path>| {
        let mut args = vec!["127.0.0.1:0".to_owned(), gateway.clone()];
        if let Some(k) = key {
            args.extend(["--relay-key-file".to_owned(), k.display().to_string()]);
        }
        let (c, port) = support::bound(Command::new(env!("CARGO_BIN_EXE_zeconnect-ohttp-relay")).args(args));
        (Kill(c), port)
    };
    let (_relay, rp) = relay_with(Some(&key_file));
    let (_bare, bare) = relay_with(None);
    let agent: ureq::Agent = ureq::Agent::config_builder().http_status_as_error(false).build().into();
    // honest: the key configuration is anybody's to fetch
    let mut got = agent.get(&gateway).call().unwrap();
    assert_eq!(got.status().as_u16(), 200);
    let keys = got.body_mut().read_to_vec().unwrap();
    let hash = keys_hash(&keys);
    let id = [0x55u8; 16];
    let (put, put_key) = encapsulate(&keys, &hash, Op::Put, &id, &vec![2u8; 4096]).unwrap();
    let post = |url: &str, field: Option<String>| {
        let mut r = agent.post(url).header("Content-Type", "message/ohttp-req");
        if let Some(f) = field {
            r = r.header(zeconnect_mailbox::RELAY_KEY_FIELD, &f);
        }
        r.send(&put[..]).unwrap().status().as_u16()
    };
    let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
    // straight to the gateway: no key, another key, a short key, the key in
    // upper case
    assert_eq!(post(&gateway, None), 403);
    assert_eq!(post(&gateway, Some("0".repeat(64))), 403);
    assert_eq!(post(&gateway, Some(hex[..63].to_owned())), 403);
    assert_eq!(post(&gateway, Some(hex.to_uppercase())), 403);
    // a relay that holds no key is refused the same way
    assert_eq!(post(&format!("http://127.0.0.1:{bare}/"), None), 403);
    // a client's own copy of the field does not pass a keyless relay either
    assert_eq!(post(&format!("http://127.0.0.1:{bare}/"), Some(hex.clone())), 403);
    // honest: through the relay that holds the key
    let mut r = agent.post(&format!("http://127.0.0.1:{rp}/")).header("Content-Type", "message/ohttp-req").send(&put[..]).unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(put_key.open_mailbox(&r.body_mut().read_to_vec().unwrap()).unwrap().0, 201);
    // and the gateway's own key, presented directly, is what the relay sends
    let (get, get_key) = encapsulate(&keys, &hash, Op::Get, &id, &[]).unwrap();
    let mut r = agent
        .post(&gateway)
        .header("Content-Type", "message/ohttp-req")
        .header(zeconnect_mailbox::RELAY_KEY_FIELD, &hex)
        .send(&get[..])
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(get_key.open_mailbox(&r.body_mut().read_to_vec().unwrap()).unwrap(), (200, vec![2u8; 4096]));
}

#[test]
fn a_relay_key_file_of_another_length_stops_the_relay() {
    let dir = std::env::temp_dir().join(format!("zc-relay-badkey-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let f = dir.join("short.key");
    std::fs::write(&f, [1u8; 31]).unwrap();
    let st = Command::new(env!("CARGO_BIN_EXE_zeconnect-ohttp-relay"))
        .args(["127.0.0.1:0".to_owned(), "http://127.0.0.1:1/.well-known/ohttp-gateway".to_owned(), "--relay-key-file".to_owned(), f.display().to_string()])
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert_eq!(st.code(), Some(2));
}

#[test]
fn the_relay_key_from_the_environment_is_sent_and_a_malformed_one_stops_it() {
    let st = Command::new(env!("CARGO_BIN_EXE_zeconnect-ohttp-relay"))
        .args(["127.0.0.1:0", "http://127.0.0.1:1/.well-known/ohttp-gateway"])
        .env("ZECONNECT_RELAY_KEY", "AB".repeat(32))
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert_eq!(st.code(), Some(2), "upper-case hex is refused");
    let dir = std::env::temp_dir().join(format!("zc-relay-env-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let key_file = dir.join("relay.key");
    let _ = std::fs::remove_file(&key_file);
    let mut mailbox = Command::new(env!("CARGO_BIN_EXE_zeconnect-mailbox"));
    let args = ["127.0.0.1:0".to_owned(), "--relay-key-file".into(), key_file.display().to_string()];
    let (mut c, mp) = support::bound(mailbox.args(args).stdout(Stdio::piped()));
    let mut line = String::new();
    BufReader::new(c.stdout.take().unwrap()).read_line(&mut line).unwrap();
    let _mailbox = Kill(c);
    let hex: String = std::fs::read(&key_file).unwrap().iter().map(|b| format!("{b:02x}")).collect();
    let gateway = format!("http://127.0.0.1:{mp}{GATEWAY_PATH}");
    let mut relay = Command::new(env!("CARGO_BIN_EXE_zeconnect-ohttp-relay"));
    let (relay, rp) = support::bound(relay.args(["127.0.0.1:0".to_owned(), gateway.clone()]).env("ZECONNECT_RELAY_KEY", &hex));
    let _relay = Kill(relay);
    let agent: ureq::Agent = ureq::Agent::config_builder().http_status_as_error(false).build().into();
    let keys = agent.get(&gateway).call().unwrap().body_mut().read_to_vec().unwrap();
    let hash = keys_hash(&keys);
    let (put, k) = encapsulate(&keys, &hash, Op::Put, &[0x66u8; 16], &vec![3u8; 4096]).unwrap();
    let mut r = agent.post(&format!("http://127.0.0.1:{rp}/")).header("Content-Type", "message/ohttp-req").send(&put[..]).unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(k.open_mailbox(&r.body_mut().read_to_vec().unwrap()).unwrap().0, 201);
}

/// A gateway that answers every request 200 `message/ohttp-res` and sends
/// back the Content-Type each request carried.
fn recording_gateway() -> (u16, std::sync::mpsc::Receiver<String>) {
    use std::io::{Read, Write};
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            let mut buf = Vec::new();
            let mut b = [0u8; 8192];
            let head_end = loop {
                let n = s.read(&mut b).unwrap();
                if n == 0 {
                    break None;
                }
                buf.extend_from_slice(&b[..n]);
                if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break Some(i);
                }
            };
            let Some(head_end) = head_end else { continue };
            let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
            let field = |name: &str| {
                head.lines()
                    .find_map(|l| l.split_once(':').filter(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.trim().to_owned()))
            };
            let len: usize = field("content-length").and_then(|v| v.parse().ok()).unwrap_or(0);
            while buf.len() < head_end + 4 + len {
                let n = s.read(&mut b).unwrap();
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&b[..n]);
            }
            tx.send(field("content-type").unwrap_or_default()).unwrap();
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: message/ohttp-res\r\nContent-Length: 1\r\nConnection: close\r\n\r\nx");
        }
    });
    (port, rx)
}

#[test]
fn the_relay_forwards_only_message_ohttp_req_and_never_its_parameters() {
    let (gp, seen) = recording_gateway();
    let mut relay = Command::new(env!("CARGO_BIN_EXE_zeconnect-ohttp-relay"));
    let (relay, rp) = support::bound(relay.args(["127.0.0.1:0".to_owned(), format!("http://127.0.0.1:{gp}{GATEWAY_PATH}")]));
    let _relay = Kill(relay);
    let agent: ureq::Agent = ureq::Agent::config_builder().http_status_as_error(false).build().into();
    let relay = format!("http://127.0.0.1:{rp}/");
    let post = |ct: Option<&str>| {
        let mut p = agent.post(&relay);
        if let Some(ct) = ct {
            p = p.header("Content-Type", ct);
        }
        p.send(&[1u8; 64][..]).unwrap().status().as_u16()
    };
    for bad in [Some("text/plain"), Some("application/octet-stream"), Some("message/ohttp-reqx"), Some(""), None] {
        assert_eq!(post(bad), 415, "{bad:?}");
    }
    assert!(seen.try_recv().is_err(), "a refused type reached the gateway");
    for good in ["message/ohttp-req", "message/ohttp-req; tag=device-7", "MESSAGE/OHTTP-REQ", " message/ohttp-req ;q=1"] {
        assert_eq!(post(Some(good)), 200, "{good:?}");
        assert_eq!(seen.recv_timeout(Duration::from_secs(5)).unwrap(), "message/ohttp-req", "{good:?}");
    }
    // the body bound is one encapsulated request and one byte more: a body
    // that long is forwarded, one byte longer is refused unread
    let sized = |n: usize| {
        agent.post(&relay).header("Content-Type", "message/ohttp-req").send(&vec![1u8; n][..]).unwrap().status().as_u16()
    };
    let bound = zeconnect::ohttp::ENC_REQUEST_LEN + 1;
    assert_eq!(sized(bound), 200);
    assert_eq!(seen.recv_timeout(Duration::from_secs(5)).unwrap(), "message/ohttp-req");
    assert_eq!(sized(bound + 1), 400);
    assert!(seen.try_recv().is_err(), "a body over the bound reached the gateway");
}

/// The relay key is accepted only as the exact lower-case hex of the key:
/// one digit changed anywhere is refused, and so is a byte whose two digits
/// are both changed by the same bits.
#[test]
fn a_relay_key_differing_in_one_digit_or_one_byte_is_refused() {
    use zeconnect_mailbox::relay_key_matches;
    let key: [u8; 32] = std::array::from_fn(|i| (i as u8).wrapping_mul(37) ^ 0x5c);
    let hex: Vec<u8> = key.iter().flat_map(|b| format!("{b:02x}").into_bytes()).collect();
    let as_str = |h: &[u8]| String::from_utf8(h.to_vec()).unwrap();
    assert!(relay_key_matches(&key, Some(&as_str(&hex))), "the key itself");
    // each digit in turn swapped for another hex digit
    for i in 0..64 {
        let mut h = hex.clone();
        h[i] = if h[i] == b'0' { b'1' } else { b'0' };
        assert!(!relay_key_matches(&key, Some(&as_str(&h))), "digit {i} changed");
    }
    // each byte's two digits changed by the same bits: '0'^'1' == '2'^'3'
    for i in 0..32 {
        let mut h = hex.clone();
        h[2 * i] ^= 1;
        h[2 * i + 1] ^= 1;
        assert!(!relay_key_matches(&key, Some(&as_str(&h))), "byte {i} changed");
    }
}

const ORIGIN: &str = "https://app.example";

/// A web page through the relay (src/http.rs): the CORS preflight is answered
/// and every answer, refusals included, carries Access-Control-Allow-Origin.
#[test]
fn a_page_can_reach_the_relay_and_the_key_configuration() {
    let mut mailbox = Command::new(env!("CARGO_BIN_EXE_zeconnect-mailbox"));
    let (mut m, mp) = support::bound(mailbox.arg("127.0.0.1:0").stdout(Stdio::piped()));
    let mut line = String::new();
    BufReader::new(m.stdout.take().unwrap()).read_line(&mut line).unwrap();
    let _mailbox = Kill(m);
    let gateway = format!("http://127.0.0.1:{mp}{GATEWAY_PATH}");
    let mut relay = Command::new(env!("CARGO_BIN_EXE_zeconnect-ohttp-relay"));
    let (relay, rp) = support::bound(relay.args(["127.0.0.1:0".to_owned(), gateway.clone()]));
    let _relay = Kill(relay);
    let relay = format!("http://127.0.0.1:{rp}/");
    let agent: ureq::Agent = ureq::Agent::config_builder().http_status_as_error(false).build().into();
    let acao = |r: &ureq::http::Response<ureq::Body>| {
        r.headers().get("access-control-allow-origin").map(|v| v.to_str().unwrap().to_owned())
    };

    // the preflight a browser sends before POSTing message/ohttp-req
    for url in [&relay, &gateway] {
        let r = agent
            .options(url.as_str())
            .header("Origin", ORIGIN)
            .header("Access-Control-Request-Method", "POST")
            .header("Access-Control-Request-Headers", "content-type")
            .call()
            .unwrap();
        assert_eq!(r.status().as_u16(), 204, "{url}");
        assert_eq!(acao(&r).as_deref(), Some("*"), "{url}");
        let methods = r.headers().get("access-control-allow-methods").unwrap().to_str().unwrap();
        assert!(methods.contains("POST") && methods.contains("GET"), "{methods}");
        let headers = r.headers().get("access-control-allow-headers").unwrap().to_str().unwrap();
        assert!(headers.contains("content-type"), "{headers}");
        assert_eq!(r.headers().get("access-control-max-age").unwrap(), "86400");
    }

    // the key configuration, readable by a page
    let mut r = agent.get(&gateway).header("Origin", ORIGIN).call().unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(acao(&r).as_deref(), Some("*"));
    let keys = r.body_mut().read_to_vec().unwrap();
    let hash = keys_hash(&keys);

    // and the same through the relay
    let mut r = agent.get(&relay).header("Origin", ORIGIN).call().unwrap();
    assert_eq!((r.status().as_u16(), acao(&r).as_deref()), (200, Some("*")));
    assert_eq!(r.body_mut().read_to_vec().unwrap(), keys);

    // an honest request through the relay: answered, and readable by a page
    let id = [0x55u8; 16];
    let (req, key) = encapsulate(&keys, &hash, Op::Put, &id, &[7u8; 4096]).unwrap();
    let mut r = agent
        .post(&relay)
        .header("Origin", ORIGIN)
        .header("Content-Type", "message/ohttp-req")
        .send(&req[..])
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(acao(&r).as_deref(), Some("*"));
    assert_eq!(key.open_mailbox(&r.body_mut().read_to_vec().unwrap()).unwrap().0, 201);

    // refusals stay refusals; each still carries the header, so a page reads the status
    let r = agent.post(&relay).header("Origin", ORIGIN).header("Content-Type", "text/plain").send(&b"x"[..]).unwrap();
    assert_eq!(r.status().as_u16(), 415);
    assert_eq!(acao(&r).as_deref(), Some("*"));
    let r = agent.get(&format!("{relay}x")).header("Origin", ORIGIN).call().unwrap();
    assert_eq!(r.status().as_u16(), 404);
    assert_eq!(acao(&r).as_deref(), Some("*"));
    let r = agent.post(&relay).header("Origin", ORIGIN).send(&b""[..]).unwrap();
    assert_eq!(r.status().as_u16(), 400);
}

/// A gateway that never answers: it reads each connection until the relay
/// closes it, and records the most connections open at once.
fn silent_gateway() -> (u16, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    use std::io::Read;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let (open, most) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let seen = most.clone();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            let (open, most) = (open.clone(), most.clone());
            std::thread::spawn(move || {
                most.fetch_max(open.fetch_add(1, SeqCst) + 1, SeqCst);
                let mut b = [0u8; 4096];
                while matches!(s.read(&mut b), Ok(n) if n > 0) {}
                open.fetch_sub(1, SeqCst);
            });
        }
    });
    (port, seen)
}

fn relay_to(gp: u16) -> (Kill, u16) {
    let mut relay = Command::new(env!("CARGO_BIN_EXE_zeconnect-ohttp-relay"));
    let (relay, rp) = support::bound(relay.args(["127.0.0.1:0".to_owned(), format!("http://127.0.0.1:{gp}{GATEWAY_PATH}")]));
    (Kill(relay), rp)
}

const OHTTP_POST: &[u8] = b"POST / HTTP/1.1\r\nHost: r\r\nContent-Type: message/ohttp-req\r\nContent-Length: 4\r\n\r\nabcd";

/// The relay holds at most 64 gateway requests at once, also when the
/// clients that sent them hang up before the gateway answers.
#[test]
fn gateway_requests_in_flight_stay_at_64_when_clients_hang_up() {
    use std::io::Write;
    use std::sync::atomic::Ordering::SeqCst;
    let (gp, most) = silent_gateway();
    let (_relay, rp) = relay_to(gp);
    let mut held = Vec::new();
    for _ in 0..64 {
        let mut s = std::net::TcpStream::connect(("127.0.0.1", rp)).unwrap();
        s.write_all(OHTTP_POST).unwrap();
        held.push(s);
    }
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(most.load(SeqCst), 64, "the first 64 reach the gateway");
    // 64 more send and hang up while the first 64 are held
    for _ in 0..64 {
        let mut s = std::net::TcpStream::connect(("127.0.0.1", rp)).unwrap();
        s.write_all(OHTTP_POST).unwrap();
        std::thread::sleep(Duration::from_millis(5));
        drop(s);
    }
    drop(held);
    std::thread::sleep(Duration::from_millis(1500));
    assert_eq!(most.load(SeqCst), 64, "more than 64 gateway requests at once");
}

/// The bound holds across the 120 s connection lifetime (http::LIMITS):
/// a request in flight when its connection's lifetime ends keeps its slot
/// until the gateway call ends (the relay's 20 s timeout). Each of 64
/// connections sends five requests the silent gateway times out (502 at
/// 20 s each, 1 s apart) and a sixth at about 105 s, which is in flight at
/// 120 s; 64 new clients then send at 121 s. Runs for about 130 s:
/// `cargo test --test relay -- --ignored`.
#[test]
#[ignore]
fn gateway_requests_in_flight_stay_at_64_past_the_connection_lifetime() {
    use std::io::{Read, Write};
    use std::sync::atomic::Ordering::SeqCst;
    let (gp, most) = silent_gateway();
    let (_relay, rp) = relay_to(gp);
    let start = std::time::Instant::now();
    let first: Vec<_> = (0..64)
        .map(|_| {
            std::thread::spawn(move || {
                let mut s = std::net::TcpStream::connect(("127.0.0.1", rp)).unwrap();
                for _ in 0..5 {
                    s.write_all(OHTTP_POST).unwrap();
                    let mut head = Vec::new();
                    let mut b = [0u8; 1];
                    while !head.ends_with(b"\r\n\r\n") && s.read(&mut b).unwrap() == 1 {
                        head.push(b[0]);
                    }
                    assert!(head.starts_with(b"HTTP/1.1 502"), "{}", String::from_utf8_lossy(&head));
                    std::thread::sleep(Duration::from_secs(1));
                }
                s.write_all(OHTTP_POST).unwrap();
                s
            })
        })
        .collect();
    let first: Vec<_> = first.into_iter().map(|t| t.join().unwrap()).collect();
    let sent = start.elapsed();
    assert!(sent > Duration::from_secs(100) && sent < Duration::from_secs(115), "sixth requests sent at {sent:?}");
    std::thread::sleep(Duration::from_secs(121).saturating_sub(start.elapsed()));
    assert_eq!(most.load(SeqCst), 64, "the first 64 reach the gateway");
    let mut second = Vec::new();
    for _ in 0..64 {
        let mut s = std::net::TcpStream::connect(("127.0.0.1", rp)).unwrap();
        s.write_all(OHTTP_POST).unwrap();
        second.push(s);
    }
    std::thread::sleep(Duration::from_secs(2));
    assert!(start.elapsed() < Duration::from_secs(125), "the first gateway calls may have ended");
    assert_eq!(most.load(SeqCst), 64, "more than 64 gateway requests at once");
    drop((first, second));
}
