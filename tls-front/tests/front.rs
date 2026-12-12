//! The binary end to end: TLS on LISTEN, bytes passed to a loopback
//! upstream, the certificate pair read again when a file changes, a broken
//! renewal leaving the previous pair in use, and the arguments it needs.
//! Certificates are made with the `openssl` command.
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};

struct Kill(Child);
impl Drop for Kill {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("zc-front-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// A self-signed P-256 pair for `localhost`, as (cert, key) PEM paths.
fn pair(d: &Path, tag: &str) -> (PathBuf, PathBuf) {
    let (c, k) = (d.join(format!("{tag}.crt")), d.join(format!("{tag}.key")));
    let ok = Command::new("openssl")
        .args(["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes"])
        .args(["-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost"])
        .args(["-addext", "basicConstraints=critical,CA:FALSE", "-days", "1"])
        .arg("-keyout")
        .arg(&k)
        .arg("-out")
        .arg(&c)
        .stderr(Stdio::null())
        .status()
        .unwrap()
        .success();
    assert!(ok, "openssl made no certificate");
    (c, k)
}

/// A loopback upstream that echoes what each connection sends.
fn echo() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            std::thread::spawn(move || {
                let mut s = s;
                let mut buf = [0u8; 64];
                while let Ok(n) = s.read(&mut buf) {
                    if n == 0 || s.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            });
        }
    });
    port
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn front(listen: u16, upstream: u16, cert: &Path, key: &Path) -> Kill {
    front_with(listen, upstream, cert, key, true, &[])
}

/// The front, its stderr drained to the end when [drain], or closed after
/// its first line otherwise.
fn front_with(listen: u16, upstream: u16, cert: &Path, key: &Path, drain: bool, extra: &[&str]) -> Kill {
    let mut c = Command::new(env!("CARGO_BIN_EXE_zeconnect-tls-front"))
        .args([format!("127.0.0.1:{listen}"), format!("127.0.0.1:{upstream}")])
        .arg("--cert")
        .arg(cert)
        .arg("--key")
        .arg(key)
        .args(extra)
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // It names its address on stderr once listening.
    let mut err = BufReader::new(c.stderr.take().unwrap());
    let mut line = String::new();
    err.read_line(&mut line).unwrap();
    assert!(line.starts_with("zeconnect-tls-front on"), "{line}");
    if drain {
        std::thread::spawn(move || std::io::copy(&mut err, &mut std::io::sink()));
    }
    Kill(c)
}

/// Sends `ping` through the front trusting only `trusted`, and returns what
/// came back, or the TLS error.
fn ping(port: u16, trusted: &Path) -> Result<Vec<u8>, String> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from_pem_file(trusted).unwrap()).unwrap();
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let conn = rustls::ClientConnection::new(Arc::new(config), ServerName::try_from("localhost").unwrap()).unwrap();
    let tcp = TcpStream::connect(("127.0.0.1", port)).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut tls = rustls::StreamOwned::new(conn, tcp);
    tls.write_all(b"ping").map_err(|e| e.to_string())?;
    let mut got = [0u8; 4];
    tls.read_exact(&mut got).map_err(|e| e.to_string())?;
    Ok(got.to_vec())
}

/// Replaces `dst` with `src` and moves its mtime on, as a renewal does.
fn renew(src: &Path, dst: &Path, secs: u64) {
    std::fs::copy(src, dst).unwrap();
    let f = std::fs::File::options().write(true).open(dst).unwrap();
    f.set_modified(SystemTime::now() + Duration::from_secs(secs)).unwrap();
}

#[test]
fn passes_bytes_and_reloads_a_renewed_pair() {
    let d = dir("reload");
    let (a_cert, a_key) = pair(&d, "a");
    let (b_cert, b_key) = pair(&d, "b");
    let (cert, key) = (d.join("live.crt"), d.join("live.key"));
    std::fs::copy(&a_cert, &cert).unwrap();
    std::fs::copy(&a_key, &key).unwrap();
    let port = free_port();
    let _f = front(port, echo(), &cert, &key);

    assert_eq!(ping(port, &a_cert).unwrap(), b"ping");
    assert!(ping(port, &b_cert).is_err(), "only the pair in use is presented");

    // A renewal is read on the next handshake, no restart.
    renew(&b_cert, &cert, 10);
    renew(&b_key, &key, 10);
    assert_eq!(ping(port, &b_cert).unwrap(), b"ping");
    assert!(ping(port, &a_cert).is_err());

    // A renewal that does not load leaves the previous pair in use.
    std::fs::write(&cert, b"not a certificate").unwrap();
    let f = std::fs::File::options().write(true).open(&cert).unwrap();
    f.set_modified(SystemTime::now() + Duration::from_secs(20)).unwrap();
    assert_eq!(ping(port, &b_cert).unwrap(), b"ping");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn needs_both_files_and_two_addresses() {
    let d = dir("args");
    let (cert, key) = pair(&d, "a");
    let up = format!("127.0.0.1:{}", echo());
    let listen = format!("127.0.0.1:{}", free_port());
    let run = |args: &[&std::ffi::OsStr]| {
        let out = Command::new(env!("CARGO_BIN_EXE_zeconnect-tls-front")).args(args).output().unwrap();
        (out.status.code(), String::from_utf8_lossy(&out.stderr).into_owned())
    };
    let (l, u) = (std::ffi::OsStr::new(&listen), std::ffi::OsStr::new(&up));
    let (fc, fk) = (std::ffi::OsStr::new("--cert"), std::ffi::OsStr::new("--key"));
    for args in [
        vec![l, u, fk, key.as_os_str()],
        vec![l, u, fc, cert.as_os_str()],
        vec![l, fc, cert.as_os_str(), fk, key.as_os_str()],
    ] {
        let (code, err) = run(&args);
        assert_eq!(code, Some(2), "{args:?}");
        assert!(err.contains("usage:"), "{args:?}: {err}");
    }
    let (code, err) = run(&[l, std::ffi::OsStr::new("10.0.0.1:80"), fc, cert.as_os_str(), fk, key.as_os_str()]);
    assert_eq!(code, Some(2));
    assert!(err.contains("loopback"), "{err}");
    let rate = std::ffi::OsStr::new("--upload-rate");
    for bad in ["2047", "1073741825", "x", ""] {
        let (code, err) = run(&[l, u, fc, cert.as_os_str(), fk, key.as_os_str(), rate, std::ffi::OsStr::new(bad)]);
        assert_eq!(code, Some(2), "{bad:?}");
        assert!(err.contains("--upload-rate must be"), "{bad:?}: {err}");
    }
    let (code, err) = run(&[l, u, fc, cert.as_os_str(), fk, key.as_os_str(), rate]);
    assert_eq!(code, Some(2));
    assert!(err.contains("usage:"), "{err}");
    let reserve = std::ffi::OsStr::new("--reserve");
    for bad in ["relay.example", "192.0.2.9:8443", "192.0.2.0/24", ""] {
        let (code, err) = run(&[l, u, fc, cert.as_os_str(), fk, key.as_os_str(), reserve, std::ffi::OsStr::new(bad)]);
        assert_eq!(code, Some(2), "{bad:?}");
        assert!(err.contains("--reserve is not an IP address"), "{bad:?}: {err}");
    }
    let (code, err) = run(&[l, u, fc, cert.as_os_str(), fk, key.as_os_str(), reserve]);
    assert_eq!(code, Some(2));
    assert!(err.contains("usage:"), "{err}");
    let _ = std::fs::remove_dir_all(&d);
}

/// An upstream that answers each connection with `answer` once the client
/// has ended its side (or at once, with `at_once`), then closes.
fn answering_upstream(answer: &'static [u8], at_once: bool) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            std::thread::spawn(move || {
                let mut s = s;
                if !at_once {
                    let _ = std::io::copy(&mut s, &mut std::io::sink());
                }
                let _ = s.write_all(answer);
            });
        }
    });
    port
}

fn tls_to(port: u16, trusted: &Path) -> rustls::StreamOwned<rustls::ClientConnection, TcpStream> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from_pem_file(trusted).unwrap()).unwrap();
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let conn = rustls::ClientConnection::new(Arc::new(config), ServerName::try_from("localhost").unwrap()).unwrap();
    let tcp = TcpStream::connect(("127.0.0.1", port)).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    rustls::StreamOwned::new(conn, tcp)
}

#[test]
fn upstream_closing_ends_the_connection_though_the_client_holds_it() {
    let d = dir("upstream-closes");
    let (cert, key) = pair(&d, "a");
    let port = free_port();
    let _front = front(port, answering_upstream(b"bye", true), &cert, &key);
    let mut tls = tls_to(port, &cert);
    let mut got = [0u8; 3];
    tls.read_exact(&mut got).unwrap();
    assert_eq!(&got, b"bye");
    // the client never ends its side; the front ends the connection
    let started = std::time::Instant::now();
    let mut rest = Vec::new();
    let r = tls.read_to_end(&mut rest);
    assert!(started.elapsed() < Duration::from_secs(4), "held {:?}: {r:?}", started.elapsed());
    assert!(rest.is_empty());
    // the address's slots are given back: 128 more such connections, all
    // still open on the client's side, and one past them is still served
    let mut held = vec![tls];
    for _ in 0..127 {
        let mut t = tls_to(port, &cert);
        let mut got = [0u8; 3];
        t.read_exact(&mut got).unwrap();
        held.push(t);
    }
    std::thread::sleep(Duration::from_millis(500));
    let mut past = tls_to(port, &cert);
    let mut got = [0u8; 3];
    past.read_exact(&mut got).expect("a connection past 128 held ones is served");
    assert_eq!(&got, b"bye");
    drop(held);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_client_that_ends_its_side_still_gets_the_answer() {
    let d = dir("half-close");
    let (cert, key) = pair(&d, "a");
    let port = free_port();
    let _front = front(port, answering_upstream(b"done", false), &cert, &key);
    let mut tls = tls_to(port, &cert);
    tls.write_all(b"request").unwrap();
    tls.conn.send_close_notify();
    tls.flush().unwrap();
    let mut got = Vec::new();
    let _ = tls.read_to_end(&mut got);
    assert_eq!(got, b"done");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_broken_renewal_with_stderr_closed_still_serves_the_previous_pair() {
    let d = dir("closed");
    let (a_cert, a_key) = pair(&d, "a");
    let (cert, key) = (d.join("live.crt"), d.join("live.key"));
    std::fs::copy(&a_cert, &cert).unwrap();
    std::fs::copy(&a_key, &key).unwrap();
    let port = free_port();
    let _f = front_with(port, echo(), &cert, &key, false, &[]);
    std::fs::write(&cert, b"not a certificate").unwrap();
    let f = std::fs::File::options().write(true).open(&cert).unwrap();
    f.set_modified(SystemTime::now() + Duration::from_secs(10)).unwrap();
    for _ in 0..2 {
        assert_eq!(ping(port, &a_cert).unwrap(), b"ping");
    }
    let _ = std::fs::remove_dir_all(&d);
}

/// Whether the front closed `s` (EOF or reset) within `wait`, rather than
/// holding it open for its handshake.
fn closed_within(s: &mut TcpStream, wait: Duration) -> bool {
    s.set_read_timeout(Some(wait)).unwrap();
    let mut b = [0u8; 1];
    match s.read(&mut b) {
        Ok(0) => true,
        Ok(_) => false,
        Err(e) => !matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut),
    }
}

#[test]
fn one_address_holds_at_most_128_connections() {
    let d = dir("per-address");
    let (cert, key) = pair(&d, "a");
    let port = free_port();
    let _front = front(port, echo(), &cert, &key);
    let open = || TcpStream::connect(("127.0.0.1", port)).unwrap();
    let mut held: Vec<TcpStream> = (0..128).map(|_| open()).collect();
    assert!(!closed_within(held.last_mut().unwrap(), Duration::from_millis(300)), "the 128th is held");
    let mut over = open();
    assert!(closed_within(&mut over, Duration::from_secs(3)), "the 129th is closed at accept");
    // a freed slot is taken again
    drop(held.pop());
    std::thread::sleep(Duration::from_millis(300));
    let mut again = open();
    assert!(!closed_within(&mut again, Duration::from_millis(300)), "a connection after one closed is held");
    drop(again);
    drop(held);
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(ping(port, &cert).unwrap(), b"ping");
    let _ = std::fs::remove_dir_all(&d);
}

/// Sends `n` bytes through the front on one TLS connection and reads the
/// echo back; returns the time taken.
fn round_trip(port: u16, trusted: &Path, n: usize) -> Duration {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from_pem_file(trusted).unwrap()).unwrap();
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let conn = rustls::ClientConnection::new(Arc::new(config), ServerName::try_from("localhost").unwrap()).unwrap();
    let tcp = TcpStream::connect(("127.0.0.1", port)).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let mut tls = rustls::StreamOwned::new(conn, tcp);
    let sent: Vec<u8> = (0..n).map(|i| (i % 251) as u8).collect();
    let t = std::time::Instant::now();
    tls.write_all(&sent).unwrap();
    let mut got = vec![0u8; n];
    tls.read_exact(&mut got).unwrap();
    let took = t.elapsed();
    assert_eq!(got, sent, "bytes pass unchanged");
    took
}

#[test]
fn an_upload_rate_holds_an_address_to_its_budget() {
    let d = dir("rate");
    let (cert, key) = pair(&d, "a");
    // 2048 B/s holds 8 s of it: 16384 bytes. TLS records add a few dozen
    // bytes each, charged too.
    let (rate, burst) = (2048usize, 16384usize);
    let port = free_port();
    let _limited = front_with(port, echo(), &cert, &key, true, &["--upload-rate", "2048"]);
    let first = round_trip(port, &cert, burst / 2);
    assert!(first < Duration::from_millis(1500), "inside the burst: {first:?}");
    // the rest of the burst and 2 s more: about 2 s
    let over = round_trip(port, &cert, burst / 2 + 2 * rate);
    assert!(over >= Duration::from_millis(1800) && over < Duration::from_secs(6), "{over:?}");
    // a new connection right after finds the address's budget spent
    let next = round_trip(port, &cert, rate);
    assert!(next >= Duration::from_millis(800), "{next:?}");
    // the same uploads without the flag pass at once
    let open_port = free_port();
    let _open = front(open_port, echo(), &cert, &key);
    let free = round_trip(open_port, &cert, burst + 3 * rate);
    assert!(free < Duration::from_millis(1500), "{free:?}");
    let _ = std::fs::remove_dir_all(&d);
}
