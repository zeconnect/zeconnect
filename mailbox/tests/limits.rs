//! What one client may hold on the mailbox and relay servers (src/http.rs):
//! hostile request heads, bodies, connection counts and descriptor
//! exhaustion each leave the server answering, and a held frame in place.
use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

mod support;

use zeconnect::ohttp::{GATEWAY_PATH, Op};
use zeconnect_mailbox::FRAME_LEN;
use zeconnect_mailbox::http::{LIMITS, Limits};

fn port_of(base: &str) -> u16 {
    base.rsplit(':').next().unwrap().parse().unwrap()
}

/// Sends `head` (and nothing more) and returns the status line the server
/// answers, or "" when it closes without answering.
fn raw(port: u16, head: &[u8]) -> String {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    let _ = s.write_all(head);
    let mut buf = Vec::new();
    let mut chunk = [0u8; 256];
    while !buf.windows(2).any(|w| w == b"\r\n") {
        match s.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
    String::from_utf8_lossy(&buf).lines().next().unwrap_or("").to_owned()
}

/// Refused unread: a 4xx status line, or closed without one.
fn refused(line: &str) -> bool {
    line.is_empty() || line.starts_with("HTTP/1.1 4")
}

/// A frame stored before the attack, read back after it.
fn frame_survives(c: &support::Client, id: [u8; 16], attack: impl FnOnce()) {
    assert_eq!(c.call(Op::Put, &id, &vec![5u8; FRAME_LEN]).0, 201);
    attack();
    let (status, body) = c.call(Op::Get, &id, &[]);
    assert_eq!((status, body.len()), (200, FRAME_LEN), "server still up, frame still held");
}

#[test]
fn a_huge_content_length_is_refused_unread() {
    let base = support::serve(10);
    let port = port_of(&base);
    let c = support::Client::new(&base);
    frame_survives(&c, [1; 16], || {
        for cl in ["4611686018427387904", "18446744073709551615", "18446744073709551616", "99999999999999999999999"] {
            let head = format!("POST {GATEWAY_PATH} HTTP/1.1\r\nHost: x\r\nContent-Type: message/ohttp-req\r\nContent-Length: {cl}\r\n\r\nabc");
            let line = raw(port, head.as_bytes());
            assert!(refused(&line), "Content-Length {cl}: {line:?}");
        }
        // sixteen at once, more than the old worker pool
        let hs: Vec<_> = (0..20)
            .map(|_| {
                std::thread::spawn(move || {
                    raw(port, format!("POST {GATEWAY_PATH} HTTP/1.1\r\nHost: x\r\nContent-Length: 18446744073709551615\r\n\r\n").as_bytes())
                })
            })
            .collect();
        for h in hs {
            h.join().unwrap();
        }
    });
}

#[test]
fn a_body_one_byte_over_the_bound_is_refused_and_one_at_it_is_read() {
    let base = support::serve(10);
    let port = port_of(&base);
    let over = zeconnect_mailbox::MAX_BODY + 1;
    let head = format!("POST {GATEWAY_PATH} HTTP/1.1\r\nHost: x\r\nContent-Type: message/ohttp-req\r\nContent-Length: {over}\r\n\r\n");
    let mut msg = head.into_bytes();
    msg.extend(vec![0u8; over]);
    assert!(raw(port, &msg).starts_with("HTTP/1.1 400"));
    // at the bound the body is read and handed on: the gateway refuses it
    // as a malformed request (400), not unread
    let at = zeconnect_mailbox::MAX_BODY;
    let mut msg = format!("POST {GATEWAY_PATH} HTTP/1.1\r\nHost: x\r\nContent-Type: message/ohttp-req\r\nContent-Length: {at}\r\n\r\n").into_bytes();
    msg.extend(vec![0u8; at]);
    assert!(raw(port, &msg).starts_with("HTTP/1.1 400"));
    // the bound is one encapsulated request and one byte more: a body that
    // long reaches the gateway, which answers its other Content-Type 415
    // where a body refused unread is answered 400
    let at = zeconnect::ohttp::ENC_REQUEST_LEN + 1;
    let mut msg = format!("POST {GATEWAY_PATH} HTTP/1.1\r\nHost: x\r\nContent-Type: text/plain\r\nContent-Length: {at}\r\n\r\n").into_bytes();
    msg.extend(vec![0u8; at]);
    assert!(raw(port, &msg).starts_with("HTTP/1.1 415"));
    // and an honest request still works
    let c = support::Client::new(&base);
    assert_eq!(c.call(Op::Put, &[9; 16], &vec![1u8; FRAME_LEN]).0, 201);
}

#[test]
fn an_oversized_head_is_refused() {
    let base = support::serve(10);
    let port = port_of(&base);
    let c = support::Client::new(&base);
    frame_survives(&c, [2; 16], || {
        // one header line far over HEAD_BUF
        let mut head = format!("GET {GATEWAY_PATH} HTTP/1.1\r\nHost: x\r\nX-Big: ").into_bytes();
        head.extend(vec![b'a'; 4 << 20]);
        head.extend_from_slice(b"\r\n\r\n");
        let line = raw(port, &head);
        assert!(line.starts_with("HTTP/1.1 431") || line.is_empty(), "{line:?}");
        // more header fields than MAX_HEADERS, each small
        let mut head = format!("GET {GATEWAY_PATH} HTTP/1.1\r\nHost: x\r\n");
        for i in 0..zeconnect_mailbox::http::MAX_HEADERS + 1 {
            head.push_str(&format!("X-{i}: v\r\n"));
        }
        head.push_str("\r\n");
        let line = raw(port, head.as_bytes());
        assert!(line.starts_with("HTTP/1.1 431") || line.is_empty(), "{line:?}");
    });
    // a head with a few ordinary headers is served
    let line = raw(port, format!("GET {GATEWAY_PATH} HTTP/1.1\r\nHost: x\r\nAccept: */*\r\nUser-Agent: t\r\n\r\n").as_bytes());
    assert!(line.starts_with("HTTP/1.1 200"), "{line:?}");
}

fn short(max_conns: usize) -> Limits {
    Limits {
        max_conns,
        header_timeout: Duration::from_secs(1),
        body_timeout: Duration::from_secs(1),
        conn_lifetime: Duration::from_secs(3),
    }
}

#[test]
fn stalled_bodies_do_not_block_others_and_are_cut_off() {
    // a long lifetime, so only body_timeout (1 s) can cut the client off
    let base = support::serve_with(10, Limits { conn_lifetime: Duration::from_secs(30), ..short(256) });
    let port = port_of(&base);
    let c = support::Client::new(&base);
    // 64 clients announce a full body and send 2 bytes of it: four times the
    // old worker pool
    let mut stalled = Vec::new();
    for _ in 0..64 {
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        write!(s, "POST {GATEWAY_PATH} HTTP/1.1\r\nHost: x\r\nContent-Type: message/ohttp-req\r\nContent-Length: {}\r\n\r\nab",
            zeconnect::ohttp::ENC_REQUEST_LEN).unwrap();
        stalled.push(s);
    }
    std::thread::sleep(Duration::from_millis(200));
    let t = Instant::now();
    assert_eq!(c.call(Op::Put, &[3; 16], &vec![9u8; FRAME_LEN]).0, 201);
    assert!(t.elapsed() < Duration::from_secs(1), "honest client waited {:?}", t.elapsed());
    // past body_timeout each stalled client is answered 400 or closed
    let mut s = stalled.remove(0);
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let t = Instant::now();
    let mut buf = [0u8; 12];
    let n = s.read(&mut buf).unwrap_or(0);
    assert!(n == 0 || &buf[..n.min(12)] == b"HTTP/1.1 400", "{:?}", &buf[..n]);
    assert!(t.elapsed() < Duration::from_secs(2), "cut off after {:?}", t.elapsed());
}

#[test]
fn a_head_that_never_ends_is_dropped() {
    let base = support::serve_with(10, short(256));
    let port = port_of(&base);
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.write_all(b"GET / HTTP/1.1\r\nHost: x\r\nX-Slow: a").unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let t = Instant::now();
    let mut buf = [0u8; 64];
    let _ = s.read(&mut buf);
    assert!(t.elapsed() < Duration::from_secs(3), "held for {:?}", t.elapsed());
}

#[test]
fn connections_past_the_bound_wait_and_are_served_once_slots_free() {
    let base = support::serve_with(10, short(4));
    let port = port_of(&base);
    // four idle connections take every slot
    let idle: Vec<_> = (0..4).map(|_| TcpStream::connect(("127.0.0.1", port)).unwrap()).collect();
    std::thread::sleep(Duration::from_millis(200));
    let t = Instant::now();
    let line = raw(port, format!("GET {GATEWAY_PATH} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes());
    // served once the idle ones are dropped at header_timeout (1 s), not before
    assert!(line.starts_with("HTTP/1.1 200"), "{line:?}");
    assert!(t.elapsed() >= Duration::from_millis(500), "served before a slot was free: {:?}", t.elapsed());
    assert!(t.elapsed() < Duration::from_secs(4), "waited {:?}", t.elapsed());
    drop(idle);
}

#[test]
fn a_kept_alive_connection_is_closed_at_its_lifetime() {
    let base = support::serve_with(10, short(256));
    let port = port_of(&base);
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(6))).unwrap();
    let t = Instant::now();
    // a request every 0.5 s keeps the head timer satisfied
    let mut closed = false;
    while t.elapsed() < Duration::from_secs(6) {
        if s.write_all(format!("GET {GATEWAY_PATH} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes()).is_err() {
            closed = true;
            break;
        }
        let mut buf = [0u8; 4096];
        match s.read(&mut buf) {
            Ok(0) | Err(_) => {
                closed = true;
                break;
            }
            Ok(_) => {}
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    assert!(closed, "kept open past conn_lifetime");
    assert!(t.elapsed() >= Duration::from_secs(2), "closed early at {:?}", t.elapsed());
}

struct Kill(Child);
impl Drop for Kill {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn wait_up(port: u16) {
    for _ in 0..100 {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("port {port} never opened");
}

/// The mailbox binary under a descriptor limit of 64: 200 connections at
/// once exhaust it; once they close, it answers again.
#[test]
fn descriptor_exhaustion_does_not_end_the_server() {
    let port = free_port();
    let _mb = Kill(
        Command::new("sh")
            .arg("-c")
            .arg(format!("ulimit -n 64 && exec '{}' 127.0.0.1:{port}", env!("CARGO_BIN_EXE_zeconnect-mailbox")))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    wait_up(port);
    let get = format!("GET {GATEWAY_PATH} HTTP/1.1\r\nHost: x\r\n\r\n");
    let held: Vec<_> = (0..200).filter_map(|_| TcpStream::connect(("127.0.0.1", port)).ok()).collect();
    std::thread::sleep(Duration::from_millis(500));
    drop(held);
    std::thread::sleep(Duration::from_millis(500));
    let mut line = String::new();
    for _ in 0..20 {
        line = raw(port, get.as_bytes());
        if line.starts_with("HTTP/1.1 200") {
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    assert!(line.starts_with("HTTP/1.1 200"), "after exhaustion: {line:?}");
}

/// The relay binary refuses a huge Content-Length unread and stays up.
#[test]
fn the_relay_refuses_a_huge_content_length_and_stays_up() {
    let port = free_port();
    let _rl = Kill(
        Command::new(env!("CARGO_BIN_EXE_zeconnect-ohttp-relay"))
            .args([format!("127.0.0.1:{port}"), format!("http://127.0.0.1:1{GATEWAY_PATH}")])
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    wait_up(port);
    for cl in ["4611686018427387904", "18446744073709551615"] {
        let line = raw(port, format!("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: {cl}\r\n\r\nab").as_bytes());
        assert!(refused(&line), "{cl}: {line:?}");
    }
    // still up: an empty POST is refused 400, another path 404
    assert!(raw(port, b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n").starts_with("HTTP/1.1 400"));
    assert!(raw(port, b"GET /x HTTP/1.1\r\nHost: x\r\n\r\n").starts_with("HTTP/1.1 404"));
}

#[test]
fn the_default_limits_hold_the_documented_values() {
    assert_eq!(LIMITS.max_conns, 1024);
    assert_eq!(LIMITS.header_timeout, Duration::from_secs(10));
    assert_eq!(LIMITS.body_timeout, Duration::from_secs(10));
    assert_eq!(LIMITS.conn_lifetime, Duration::from_secs(120));
}
