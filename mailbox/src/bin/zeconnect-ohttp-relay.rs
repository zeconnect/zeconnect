//! zeconnect-ohttp-relay LISTEN GATEWAY_URL [--relay-key-file PATH]
//!
//! Oblivious HTTP relay (RFC 9458 §6.2): forwards each `POST /` carrying
//! `message/ohttp-req` to GATEWAY_URL (an http or https URL ending in
//! /.well-known/ohttp-gateway; https is verified against the webpki roots)
//! with only that content type, without parameters, and the body; any other
//! content type is answered 415. `GET /` is answered with the gateway's key
//! configuration, so a client need not show the gateway its address to read
//! it. Either way it returns the gateway's
//! status, content type and body. It logs nothing. Unlinkability holds only
//! when the relay is run by a party other than the directory's operator
//! (docs/CONNECT.md §3.1).
//!
//! With `--relay-key-file`, every forwarded request carries the 32-byte key
//! in that file, hex, in `Zeconnect-Relay-Key`: a mailbox started with the
//! same key takes a POST only with it. Without the flag the key is read from
//! `ZECONNECT_RELAY_KEY` when it is set, as 64 lower-case hex digits (the
//! deploy kit's EnvironmentFile); anything else there stops the start.
use std::sync::Arc;
use std::time::Duration;

use zeconnect::ohttp::ENC_REQUEST_LEN;
use zeconnect_mailbox::HttpAnswer;
use zeconnect_mailbox::http::{LIMITS, Req};

/// Gateway requests in flight at once, whether or not their connections
/// are still open; each holds one blocking thread and one permit for at
/// most the agent's 20 s timeout.
const UPSTREAM: usize = 64;

fn main() {
    let mut args = std::env::args().skip(1);
    let usage = "usage: zeconnect-ohttp-relay LISTEN GATEWAY_URL [--relay-key-file PATH]";
    let (Some(listen), Some(gateway)) = (args.next(), args.next()) else {
        eprintln!("{usage}");
        std::process::exit(2)
    };
    let relay_key: Option<Arc<str>> = match (args.next().as_deref(), args.next(), args.next()) {
        (None, None, None) => None,
        (Some("--relay-key-file"), Some(path), None) => {
            let key: [u8; 32] = std::fs::read(&path).ok().and_then(|b| b.try_into().ok()).unwrap_or_else(|| {
                eprintln!("{path} must hold exactly 32 bytes");
                std::process::exit(2)
            });
            Some(key.iter().map(|b| format!("{b:02x}")).collect::<String>().into())
        }
        _ => {
            eprintln!("{usage}");
            std::process::exit(2)
        }
    };
    let relay_key = relay_key.or_else(|| {
        let v = std::env::var("ZECONNECT_RELAY_KEY").ok()?;
        if v.len() != 64 || !v.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
            eprintln!("ZECONNECT_RELAY_KEY must be 64 lower-case hex digits");
            std::process::exit(2)
        }
        Some(v.into())
    });
    let listener = std::net::TcpListener::bind(&listen).unwrap_or_else(|e| {
        eprintln!("bind {listen}: {e}");
        std::process::exit(2)
    });
    // The gateway URL is the only destination: a redirect is not followed.
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .max_redirects(0)
        .timeout_global(Some(Duration::from_secs(20)))
        .build()
        .into();
    // The address bound, which names the port the OS chose for `:0`.
    let bound = listener.local_addr().map_or_else(|_| listen.clone(), |a| a.to_string());
    eprintln!("zeconnect-ohttp-relay on {bound} -> {gateway}");
    let gateway: Arc<str> = gateway.into();
    let upstream = Arc::new(tokio::sync::Semaphore::new(UPSTREAM));
    let served = zeconnect_mailbox::http::run(listener, LIMITS, ENC_REQUEST_LEN + 1, move |r: Req| {
        let (agent, gateway, upstream, relay_key) = (agent.clone(), gateway.clone(), upstream.clone(), relay_key.clone());
        async move {
            let get = r.method == "GET";
            if !(get || r.method == "POST") || r.path != "/" {
                return answer(404, "text/plain", Vec::new());
            }
            if !get && r.body.is_empty() {
                return answer(400, "text/plain", Vec::new());
            }
            // Media types compare case-insensitively; parameters are ignored
            // (RFC 9110 §8.3.1) and never forwarded.
            let is_req = r
                .content_type
                .as_deref()
                .and_then(|c| c.split(';').next())
                .is_some_and(|t| t.trim().eq_ignore_ascii_case("message/ohttp-req"));
            if !get && !is_req {
                return answer(415, "text/plain", Vec::new());
            }
            let Ok(slot) = upstream.acquire_owned().await else {
                return answer(503, "text/plain", Vec::new());
            };
            // The permit lives in the blocking call, so a connection that
            // reaches its lifetime while the call runs does not free it early.
            tokio::task::spawn_blocking(move || {
                let _slot = slot;
                forward(&agent, &gateway, relay_key.as_deref(), r)
            })
            .await
            .unwrap_or_else(|_| answer(502, "text/plain", Vec::new()))
        }
    });
    eprintln!("serve {listen}: {served:?}");
    std::process::exit(2)
}

fn answer(status: u16, content_type: &'static str, body: Vec<u8>) -> HttpAnswer {
    HttpAnswer { status, content_type, body }
}

/// The types the gateway answers with (zeconnect_mailbox::handle_http);
/// any other is answered as octet-stream.
fn known_type(ct: &str) -> &'static str {
    let t = ct.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    match t.as_str() {
        "message/ohttp-res" => "message/ohttp-res",
        "application/ohttp-keys" => "application/ohttp-keys",
        "application/problem+json" => "application/problem+json",
        "text/plain" => "text/plain",
        _ => "application/octet-stream",
    }
}

fn forward(agent: &ureq::Agent, gateway: &str, relay_key: Option<&str>, r: Req) -> HttpAnswer {
    let sent = if r.method == "GET" {
        agent.get(gateway).header("Accept", "application/ohttp-keys").call()
    } else {
        let mut post = agent.post(gateway).header("Content-Type", "message/ohttp-req");
        if let Some(k) = relay_key {
            post = post.header(zeconnect_mailbox::RELAY_KEY_FIELD, k);
        }
        post.send(&r.body[..])
    };
    match sent {
        Ok(resp) if resp.status().is_redirection() => answer(502, "text/plain", Vec::new()),
        Ok(mut resp) => {
            let status = resp.status().as_u16();
            let rct = resp.headers().get("content-type").and_then(|v| v.to_str().ok()).map_or("text/plain", known_type);
            match resp.body_mut().with_config().limit(1 << 16).read_to_vec() {
                Ok(b) => answer(status, rct, b),
                Err(_) => answer(502, "text/plain", Vec::new()),
            }
        }
        Err(_) => answer(502, "text/plain", Vec::new()),
    }
}
