//! HTTP/1.1 server shared by the mailbox and the Oblivious HTTP relay.
//!
//! Every resource a client can hold is bounded:
//!
//! - connections: at most `Limits::max_conns` at once; a connection beyond
//!   that waits in the listen backlog until one closes;
//! - lifetime: a connection is closed `Limits::conn_lifetime` after it was
//!   accepted, whatever it is doing;
//! - headers: the request head must arrive within `Limits::header_timeout`,
//!   in at most `HEAD_BUF` bytes and `MAX_HEADERS` fields;
//! - body: at most `max_body` bytes, read within `Limits::body_timeout`; a
//!   larger declared or sent body is answered 400 without being read.
//!
//! Browsers: every answer carries `Access-Control-Allow-Origin: *`, and a
//! CORS preflight (`OPTIONS`) is answered 204 without reaching the handler,
//! so a web page may POST `message/ohttp-req` to the relay and GET the key
//! configuration. No request carries credentials, so `*` grants nothing a
//! non-browser client lacks. The browser's `Origin` header names the page to
//! the server that receives it.
//!
//! A failed `accept` (for example, no file descriptor free) is retried after
//! `ACCEPT_BACKOFF`; it never ends the server.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::header::{
    ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS, ACCESS_CONTROL_ALLOW_ORIGIN, ACCESS_CONTROL_MAX_AGE,
    CONTENT_TYPE, HeaderValue,
};
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::sync::Semaphore;

use crate::HttpAnswer;

/// Largest request head buffered, in bytes (hyper's minimum is 8192).
pub const HEAD_BUF: usize = 16 * 1024;
/// Most header fields in one request.
pub const MAX_HEADERS: usize = 32;
/// Wait after a failed `accept` before the next.
pub const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);

/// Bounds on what one client may hold.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub max_conns: usize,
    pub header_timeout: Duration,
    pub body_timeout: Duration,
    pub conn_lifetime: Duration,
}

/// The bounds both servers run with. `max_conns` stays above the TLS
/// front's 512 so the front, not this server, is where connections queue;
/// the systemd units raise the descriptor limit above it (LimitNOFILE).
pub const LIMITS: Limits = Limits {
    max_conns: 1024,
    header_timeout: Duration::from_secs(10),
    body_timeout: Duration::from_secs(10),
    conn_lifetime: Duration::from_secs(120),
};

/// One request as the handlers see it. `path` is the request target's path
/// and query, as sent.
pub struct Req {
    pub method: String,
    pub path: String,
    pub content_type: Option<String>,
    /// The `Zeconnect-Relay-Key` field (`crate::RELAY_KEY_FIELD`), if any.
    pub relay_key: Option<String>,
    pub body: Vec<u8>,
}

/// Serves `handler` on `listener` until the process ends. Builds its own
/// runtime; call from a plain thread. `max_body` bounds the bytes read per
/// request; a body over it is answered 400 and the handler is not called.
pub fn run<H, F>(listener: std::net::TcpListener, limits: Limits, max_body: usize, handler: H) -> std::io::Result<()>
where
    H: Fn(Req) -> F + Send + Sync + 'static,
    F: Future<Output = HttpAnswer> + Send + 'static,
{
    listener.set_nonblocking(true)?;
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    rt.block_on(accept_loop(listener, limits, max_body, Arc::new(handler)))
}

async fn accept_loop<H, F>(
    listener: std::net::TcpListener,
    limits: Limits,
    max_body: usize,
    handler: Arc<H>,
) -> std::io::Result<()>
where
    H: Fn(Req) -> F + Send + Sync + 'static,
    F: Future<Output = HttpAnswer> + Send + 'static,
{
    let listener = tokio::net::TcpListener::from_std(listener)?;
    let slots = Arc::new(Semaphore::new(limits.max_conns));
    loop {
        let permit = slots.clone().acquire_owned().await.expect("semaphore is never closed");
        let stream = loop {
            match listener.accept().await {
                Ok((s, _)) => break s,
                Err(_) => tokio::time::sleep(ACCEPT_BACKOFF).await,
            }
        };
        let handler = handler.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let svc = service_fn(move |req: Request<Incoming>| {
                let handler = handler.clone();
                async move { Ok::<_, std::convert::Infallible>(one(req, &limits, max_body, &*handler).await) }
            });
            let mut b = hyper::server::conn::http1::Builder::new();
            b.timer(TokioTimer::new())
                .header_read_timeout(limits.header_timeout)
                .max_buf_size(HEAD_BUF)
                .max_headers(MAX_HEADERS);
            let conn = b.serve_connection(TokioIo::new(stream), svc);
            let _ = tokio::time::timeout(limits.conn_lifetime, conn).await;
        });
    }
}

async fn one<H, F>(req: Request<Incoming>, limits: &Limits, max_body: usize, handler: &H) -> Response<Full<Bytes>>
where
    H: Fn(Req) -> F,
    F: Future<Output = HttpAnswer>,
{
    if req.method() == hyper::Method::OPTIONS {
        let mut r = Response::new(Full::new(Bytes::new()));
        *r.status_mut() = hyper::StatusCode::NO_CONTENT;
        let h = r.headers_mut();
        h.insert(ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
        h.insert(ACCESS_CONTROL_ALLOW_METHODS, HeaderValue::from_static("GET, POST"));
        h.insert(ACCESS_CONTROL_ALLOW_HEADERS, HeaderValue::from_static("content-type"));
        h.insert(ACCESS_CONTROL_MAX_AGE, HeaderValue::from_static("86400"));
        return r;
    }
    let method = req.method().as_str().to_owned();
    let path = req.uri().path_and_query().map_or("/", |p| p.as_str()).to_owned();
    let content_type = req.headers().get(CONTENT_TYPE).and_then(|v| v.to_str().ok()).map(str::to_owned);
    let relay_key = req.headers().get(crate::RELAY_KEY_FIELD).and_then(|v| v.to_str().ok()).map(str::to_owned);
    let body = Limited::new(req.into_body(), max_body).collect();
    let a = match tokio::time::timeout(limits.body_timeout, body).await {
        Ok(Ok(b)) => handler(Req { method, path, content_type, relay_key, body: b.to_bytes().to_vec() }).await,
        _ => HttpAnswer { status: 400, content_type: "text/plain", body: Vec::new() },
    };
    let mut r = Response::new(Full::new(Bytes::from(a.body)));
    *r.status_mut() = hyper::StatusCode::from_u16(a.status).unwrap_or(hyper::StatusCode::INTERNAL_SERVER_ERROR);
    r.headers_mut().insert(CONTENT_TYPE, HeaderValue::from_static(a.content_type));
    r.headers_mut().insert(ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    r
}
