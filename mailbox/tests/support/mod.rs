//! A mailbox client over the Oblivious HTTP gateway (docs/CONNECT.md §3.1),
//! posting straight to the gateway as a relay would forward.
#![allow(dead_code)]
use std::time::Duration;

use zeconnect::ohttp::{GATEWAY_PATH, Op, encapsulate, keys_hash};
use zeconnect_mailbox::Store;

pub struct Client {
    pub url: String,
    pub keys: Vec<u8>,
    pub hash: [u8; 32],
    pub agent: ureq::Agent,
}

impl Client {
    pub fn new(base: &str) -> Self {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(10)))
            .build()
            .into();
        let url = format!("{base}{GATEWAY_PATH}");
        let mut r = agent.get(&url).call().unwrap();
        assert_eq!(r.status().as_u16(), 200);
        assert_eq!(r.headers().get("content-type").unwrap(), "application/ohttp-keys");
        let keys = r.body_mut().read_to_vec().unwrap();
        let hash = keys_hash(&keys);
        Client { url, keys, hash, agent }
    }

    pub fn call(&self, op: Op, id: &[u8; 16], frame: &[u8]) -> (u16, Vec<u8>) {
        let (req, key) = encapsulate(&self.keys, &self.hash, op, id, frame).unwrap();
        let mut r = self.agent.post(&self.url).header("Content-Type", "message/ohttp-req").send(&req[..]).unwrap();
        assert_eq!(r.status().as_u16(), 200);
        assert_eq!(r.headers().get("content-type").unwrap(), "message/ohttp-res");
        key.open_mailbox(&r.body_mut().read_to_vec().unwrap()).unwrap()
    }
}

/// Serves a fresh store behind a gateway on a free port; returns the base URL.
pub fn serve(max_frames: usize) -> String {
    serve_with(max_frames, zeconnect_mailbox::http::LIMITS)
}

/// As `serve`, within `limits`.
pub fn serve_with(max_frames: usize, limits: zeconnect_mailbox::http::Limits) -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let store = Store::new(max_frames, Duration::from_secs(60));
        let gateway = zeconnect::ohttp::Gateway::from_seed(1, &[3u8; 32]).unwrap();
        zeconnect_mailbox::serve(listener, limits, store.into(), gateway.into()).unwrap();
    });
    format!("http://127.0.0.1:{port}")
}

/// Starts `cmd`, whose listen address is `127.0.0.1:0`, and returns it with
/// the port it bound: the one named by the `… on 127.0.0.1:<port>` line it
/// prints on stderr once it holds the port. Its other stderr is read and
/// dropped, so a full pipe never stalls it.
pub fn bound(cmd: &mut std::process::Command) -> (std::process::Child, u16) {
    let (c, port, _) = bound_after(cmd);
    (c, port)
}

/// [`bound`], with what the process printed on stderr before that line.
// The caller owns the child and waits on it (each test's `Kill`).
#[allow(clippy::zombie_processes)]
pub fn bound_after(cmd: &mut std::process::Command) -> (std::process::Child, u16, String) {
    use std::io::BufRead;
    let mut c = cmd.stderr(std::process::Stdio::piped()).spawn().unwrap();
    let mut err = std::io::BufReader::new(c.stderr.take().unwrap());
    let mut seen = String::new();
    loop {
        let mut line = String::new();
        if err.read_line(&mut line).unwrap() == 0 {
            let _ = c.kill();
            let _ = c.wait();
            panic!("exited before it listened: {seen:?}");
        }
        let port =
            line.split_once(" on 127.0.0.1:").and_then(|(_, r)| r.split(|ch: char| !ch.is_ascii_digit()).next()?.parse().ok());
        if let Some(port) = port {
            std::thread::spawn(move || std::io::copy(&mut err, &mut std::io::sink()));
            return (c, port, seen);
        }
        seen.push_str(&line);
    }
}
