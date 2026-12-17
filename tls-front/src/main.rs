//! zeconnect-tls-front LISTEN UPSTREAM --cert PEM --key PEM
//!
//! Terminates TLS on LISTEN and passes each connection's bytes to UPSTREAM,
//! a plain-TCP service on a loopback address (the mailbox or the relay).
//! The certificate chain and key are read from PEM files and read again on
//! the next handshake after either file's modification time changes, so a
//! renewal needs no restart; a file that fails to load leaves the previous
//! pair in use. Nothing about connections is logged.
//!
//! Limits: `MAX_CONNECTIONS` at once and `PER_ADDRESS` from one client
//! address (further connections are closed at accept), `HANDSHAKE_TIMEOUT`
//! for the TLS handshake, `UPSTREAM_TIMEOUT` to connect upstream, and
//! `CONNECTION_LIFETIME` for the whole exchange. A connection ends when
//! upstream ends its side, so a client holding a connection open holds its
//! slot only as long as upstream keeps the connection. A client address is
//! an IPv4 address or an IPv6 /64 (an IPv4-mapped IPv6 address is its IPv4
//! address). `PER_ADDRESS` is above the relay's 64 upstream requests, which
//! all reach the mailbox's front from the relay's one address.
//!
//! `--reserve ADDRESS` gives that client address its own `PER_ADDRESS`
//! slots beside the shared `MAX_CONNECTIONS`: connections from it never
//! take a shared slot, and nobody else takes one of its. On the mailbox's
//! front it names the relay's address, so other clients filling the shared
//! slots do not shut the relay out.
//!
//! `--upload-rate BYTES` gives each client address a budget of BYTES a
//! second for the bytes it sends, shared by all its connections and holding
//! at most `UPLOAD_BURST_SECS` seconds of it; a connection that has spent
//! the budget waits, and nothing is refused. It belongs on the relay's front
//! only: every request reaches the mailbox's front from the relay's one
//! address.
use std::fs;
use std::io::Write;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use rustls::crypto::ring::{default_provider, sign::any_supported_type};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_rustls::TlsAcceptor;

const MAX_CONNECTIONS: usize = 512;
const PER_ADDRESS: usize = 128;
// above the relay's upstream bound (zeconnect-ohttp-relay UPSTREAM, 64); four
// addresses fill MAX_CONNECTIONS
const _: () = assert!(PER_ADDRESS > 64 && MAX_CONNECTIONS.div_ceil(PER_ADDRESS) == 4);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(5);
const CONNECTION_LIFETIME: Duration = Duration::from_secs(120);
/// Seconds of `--upload-rate` an address's budget holds.
const UPLOAD_BURST_SECS: u64 = 8;
/// Bytes read from a client before its budget is charged.
const READ_BUF: usize = 16 * 1024;
/// `--upload-rate` bounds: a budget holds at least one read, and the
/// arithmetic in [`Budgets::take`] stays far inside `i128`.
const MIN_UPLOAD_RATE: u64 = 2048;
const MAX_UPLOAD_RATE: u64 = 1 << 30;
const _: () = assert!(MIN_UPLOAD_RATE * UPLOAD_BURST_SECS >= READ_BUF as u64);
/// How often budgets back at their full burst are forgotten.
const SWEEP_EVERY: Duration = Duration::from_secs(10);

/// The address a client is counted and budgeted by: an IPv4 address, or the
/// /64 holding an IPv6 one, an IPv4-mapped IPv6 address being its IPv4
/// address.
fn client_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(a) => match a.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(std::net::Ipv6Addr::from(u128::from(a) & !((1u128 << 64) - 1))),
        },
    }
}

fn parse_reserve(s: &str) -> Result<IpAddr, String> {
    s.parse::<IpAddr>().map(client_key).map_err(|_| format!("--reserve is not an IP address: {s}"))
}

fn fail(msg: &str) -> ! {
    eprintln!("{msg}");
    std::process::exit(2)
}

fn load(cert: &Path, key: &Path) -> Result<Arc<CertifiedKey>, String> {
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert)
        .map_err(|e| format!("{}: {e}", cert.display()))?
        .collect::<Result<_, _>>()
        .map_err(|e| format!("{}: {e}", cert.display()))?;
    if chain.is_empty() {
        return Err(format!("{}: no certificate", cert.display()));
    }
    let key = PrivateKeyDer::from_pem_file(key).map_err(|e| format!("{}: {e}", key.display()))?;
    let signer = any_supported_type(&key).map_err(|e| format!("key: {e}"))?;
    let ck = CertifiedKey::new(chain, signer);
    ck.keys_match().map_err(|e| format!("certificate and key do not match: {e}"))?;
    Ok(Arc::new(ck))
}

fn mtime(p: &Path) -> Option<SystemTime> {
    fs::metadata(p).and_then(|m| m.modified()).ok()
}

/// The current certificate, reloaded when either file's mtime changes.
#[derive(Debug)]
struct Reloading {
    cert: PathBuf,
    key: PathBuf,
    state: Mutex<(Option<SystemTime>, Option<SystemTime>, Arc<CertifiedKey>)>,
}

impl Reloading {
    fn new(cert: PathBuf, key: PathBuf) -> Result<Self, String> {
        let (mc, mk) = (mtime(&cert), mtime(&key));
        let ck = load(&cert, &key)?;
        Ok(Self { cert, key, state: Mutex::new((mc, mk, ck)) })
    }

    fn current(&self) -> Arc<CertifiedKey> {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let (mc, mk) = (mtime(&self.cert), mtime(&self.key));
        if (mc, mk) != (s.0, s.1) {
            match load(&self.cert, &self.key) {
                Ok(ck) => *s = (mc, mk, ck),
                // Keep serving the previous pair; try again on the next change.
                // The note is best effort: a closed stderr fails the write,
                // and the handshake goes on.
                Err(e) => {
                    s.0 = mc;
                    s.1 = mk;
                    let _ = writeln!(std::io::stderr(), "certificate not reloaded: {e}");
                }
            }
        }
        s.2.clone()
    }
}

impl ResolvesServerCert for Reloading {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.current())
    }
}

/// UPSTREAM must be a loopback socket address: the front is never an open proxy.
/// Open connections per client address.
#[derive(Debug, Default)]
struct PerAddress(Mutex<HashMap<IpAddr, usize>>);

/// One counted connection; dropping it gives the address's slot back.
struct AddressSlot(Arc<PerAddress>, IpAddr);

impl PerAddress {
    /// A slot for `ip`, or None when it already holds `cap`.
    fn take(self: &Arc<Self>, ip: IpAddr, cap: usize) -> Option<AddressSlot> {
        let mut m = self.0.lock().unwrap_or_else(|p| p.into_inner());
        let n = m.entry(ip).or_insert(0);
        if *n >= cap {
            return None;
        }
        *n += 1;
        Some(AddressSlot(self.clone(), ip))
    }

    #[cfg(test)]
    fn held(&self, ip: IpAddr) -> usize {
        self.0.lock().unwrap_or_else(|p| p.into_inner()).get(&ip).copied().unwrap_or(0)
    }
}

impl Drop for AddressSlot {
    fn drop(&mut self) {
        let mut m = self.0.0.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(n) = m.get_mut(&self.1) {
            *n -= 1;
            if *n == 0 {
                m.remove(&self.1);
            }
        }
    }
}

/// Who is let in at accept: `PER_ADDRESS` per client, then a slot of the
/// shared pool, or of the reserved pool for the `--reserve` client.
struct Admission {
    per_address: Arc<PerAddress>,
    shared: Arc<Semaphore>,
    reserved: Arc<Semaphore>,
    reserve: Option<IpAddr>,
}

/// What an admitted connection holds; dropping it gives both back.
struct Admitted(#[allow(dead_code)] AddressSlot, #[allow(dead_code)] OwnedSemaphorePermit);

impl Admission {
    fn new(reserve: Option<IpAddr>) -> Self {
        Admission {
            per_address: Arc::new(PerAddress::default()),
            shared: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
            reserved: Arc::new(Semaphore::new(PER_ADDRESS)),
            reserve,
        }
    }

    /// The slots for a connection from `peer`, or None when it is to be closed.
    fn admit(&self, peer: IpAddr) -> Option<Admitted> {
        let client = client_key(peer);
        let slot = self.per_address.take(client, PER_ADDRESS)?;
        let pool = if self.reserve == Some(client) { &self.reserved } else { &self.shared };
        let permit = pool.clone().try_acquire_owned().ok()?;
        Some(Admitted(slot, permit))
    }
}

/// Per address: bytes left and the instant they were counted at.
type Ledger = HashMap<IpAddr, (i128, Instant)>;

/// Upload budgets per client address (`--upload-rate`).
#[derive(Debug)]
struct Budgets {
    rate: u64,
    burst: u64,
    /// Per address: bytes left (negative while connections wait for bytes
    /// already charged) as of the instant beside it; and the last sweep.
    state: Mutex<(Ledger, Instant)>,
}

impl Budgets {
    fn new(rate: u64, now: Instant) -> Self {
        Budgets { rate, burst: rate * UPLOAD_BURST_SECS, state: Mutex::new((HashMap::new(), now)) }
    }

    /// `left` refilled at `rate` from `at` to `now`, at most `burst`.
    fn refilled(&self, left: i128, at: Instant, now: Instant) -> i128 {
        // A Duration is below 2^94 ns and the rate at most 2^30: the
        // product fits u128, and the quotient i128.
        let ns = now.saturating_duration_since(at).as_nanos();
        let add = (ns * u128::from(self.rate) / 1_000_000_000) as i128;
        (left + add).min(i128::from(self.burst))
    }

    /// Charges `n` bytes to `ip` at `now` and returns how long its sender
    /// waits before passing them on: zero while the budget covers them,
    /// else until the rate has paid for every byte charged so far.
    fn take(&self, ip: IpAddr, n: u64, now: Instant) -> Duration {
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let (m, last_sweep) = &mut *st;
        if now.saturating_duration_since(*last_sweep) >= SWEEP_EVERY {
            m.retain(|_, (left, at)| self.refilled(*left, *at, now) < i128::from(self.burst));
            *last_sweep = now;
        }
        let (left, at) = m.get(&ip).copied().unwrap_or((i128::from(self.burst), now));
        let left = self.refilled(left, at, now) - i128::from(n);
        m.insert(ip, (left, now));
        if left >= 0 {
            return Duration::ZERO;
        }
        let ns = (-left) as u128 * 1_000_000_000 / u128::from(self.rate);
        Duration::from_nanos(u64::try_from(ns).unwrap_or(u64::MAX))
    }

    #[cfg(test)]
    fn tracked(&self) -> usize {
        self.state.lock().unwrap().0.len()
    }
}

fn parse_upload_rate(s: &str) -> Result<u64, String> {
    match s.parse::<u64>() {
        Ok(r) if (MIN_UPLOAD_RATE..=MAX_UPLOAD_RATE).contains(&r) => Ok(r),
        _ => Err(format!("--upload-rate must be {MIN_UPLOAD_RATE}..={MAX_UPLOAD_RATE} bytes a second: {s}")),
    }
}

/// Copies `r` to `w`, charging each read to `ip`'s budget, when there are
/// budgets, and waiting as it says, then shuts `w` down at end of input.
async fn upload<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    mut r: R,
    mut w: W,
    ip: IpAddr,
    budgets: Option<&Budgets>,
) -> std::io::Result<()> {
    let mut buf = vec![0u8; READ_BUF];
    loop {
        let n = r.read(&mut buf).await?;
        if n == 0 {
            return w.shutdown().await;
        }
        if let Some(budgets) = budgets {
            let wait = budgets.take(ip, n as u64, Instant::now());
            if !wait.is_zero() {
                tokio::time::sleep(wait).await;
            }
        }
        w.write_all(&buf[..n]).await?;
    }
}

async fn download<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(mut r: R, mut w: W) -> std::io::Result<()> {
    tokio::io::copy(&mut r, &mut w).await?;
    w.shutdown().await
}

fn parse_upstream(s: &str) -> Result<SocketAddr, String> {
    let a: SocketAddr = s.parse().map_err(|_| format!("UPSTREAM is not ip:port: {s}"))?;
    if !a.ip().is_loopback() {
        return Err(format!("UPSTREAM must be a loopback address: {s}"));
    }
    Ok(a)
}

async fn serve_one(tcp: TcpStream, acceptor: TlsAcceptor, upstream: SocketAddr, budgets: Option<Arc<Budgets>>) {
    let _ = tcp.set_nodelay(true);
    let Ok(peer) = tcp.peer_addr() else { return };
    let Ok(Ok(tls)) = tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await else { return };
    let Ok(Ok(up)) = tokio::time::timeout(UPSTREAM_TIMEOUT, TcpStream::connect(upstream)).await else { return };
    let _ = up.set_nodelay(true);
    let (tls_r, tls_w) = tokio::io::split(tls);
    let (up_r, up_w) = up.into_split();
    let up_task = upload(tls_r, up_w, client_key(peer.ip()), budgets.as_deref());
    let down_task = download(up_r, tls_w);
    // Upstream ending its side ends the exchange; the client ending its side
    // leaves upstream to answer.
    let exchange = async {
        tokio::pin!(up_task, down_task);
        tokio::select! {
            _ = &mut down_task => {}
            r = &mut up_task => {
                if r.is_ok() {
                    let _ = down_task.await;
                }
            }
        }
    };
    let _ = tokio::time::timeout(CONNECTION_LIFETIME, exchange).await;
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let usage = "usage: zeconnect-tls-front LISTEN UPSTREAM --cert PEM --key PEM [--upload-rate BYTES] [--reserve ADDRESS]";
    let (mut pos, mut cert, mut key, mut rate, mut reserve) = (Vec::new(), None, None, None, None);
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--cert" => cert = Some(PathBuf::from(it.next().unwrap_or_else(|| fail(usage)))),
            "--key" => key = Some(PathBuf::from(it.next().unwrap_or_else(|| fail(usage)))),
            "--upload-rate" => {
                let v = it.next().unwrap_or_else(|| fail(usage));
                rate = Some(parse_upload_rate(&v).unwrap_or_else(|e| fail(&e)));
            }
            "--reserve" => {
                let v = it.next().unwrap_or_else(|| fail(usage));
                reserve = Some(parse_reserve(&v).unwrap_or_else(|e| fail(&e)));
            }
            _ => pos.push(a),
        }
    }
    let ([listen, upstream], Some(cert), Some(key)) = (<[String; 2]>::try_from(pos).unwrap_or_else(|_| fail(usage)), cert, key)
    else {
        fail(usage)
    };
    let upstream = parse_upstream(&upstream).unwrap_or_else(|e| fail(&e));
    let resolver = Arc::new(Reloading::new(cert, key).unwrap_or_else(|e| fail(&e)));
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap_or_else(|e| fail(&format!("tls: {e}")))
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap_or_else(|e| fail(&format!("runtime: {e}")));
    rt.block_on(async move {
        let listener = TcpListener::bind(&listen).await.unwrap_or_else(|e| fail(&format!("bind {listen}: {e}")));
        // The address bound, which names the port the OS chose for `:0`.
        let bound = listener.local_addr().map_or_else(|_| listen.clone(), |a| a.to_string());
        eprintln!("zeconnect-tls-front on {bound} -> {upstream}");
        let admission = Admission::new(reserve);
        let budgets = rate.map(|r| Arc::new(Budgets::new(r, Instant::now())));
        loop {
            let Ok((tcp, peer)) = listener.accept().await else { continue };
            let Some(admitted) = admission.admit(peer.ip()) else { continue };
            let (acceptor, budgets) = (acceptor.clone(), budgets.clone());
            tokio::spawn(async move {
                serve_one(tcp, acceptor, upstream, budgets).await;
                drop(admitted);
            });
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_holds_at_most_its_cap_and_gets_slots_back() {
        let p = Arc::new(PerAddress::default());
        let a: IpAddr = "192.0.2.1".parse().unwrap();
        let b: IpAddr = "2001:db8::1".parse().unwrap();
        let mut held: Vec<_> = (0..3).map(|_| p.take(a, 3).expect("under the cap")).collect();
        assert!(p.take(a, 3).is_none(), "one past the cap");
        let other = p.take(b, 3).expect("another address is not limited by the first");
        assert_eq!((p.held(a), p.held(b)), (3, 1));
        drop(held.remove(0));
        assert_eq!(p.held(a), 2);
        assert!(p.take(a, 3).is_some(), "a freed slot is taken again");
        drop(other);
        assert_eq!(p.held(b), 0);
        assert!(p.0.lock().unwrap().get(&b).is_none(), "an address with nothing open is forgotten");
    }

    const RATE: u64 = 4096;
    const BURST: u64 = RATE * UPLOAD_BURST_SECS;
    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }
    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    #[test]
    fn a_budget_covers_its_burst_then_waits_for_the_rate() {
        let t0 = Instant::now();
        let b = Budgets::new(RATE, t0);
        let a = ip("192.0.2.1");
        assert_eq!(b.take(a, BURST, t0), Duration::ZERO, "the whole burst at once");
        assert_eq!(b.take(a, RATE, t0), secs(1), "one second of rate past it");
        assert_eq!(b.take(a, RATE / 2, t0), Duration::from_millis(1500), "charges queue up");
        // 1.5 s later the debt is paid; the next byte waits 1/RATE s
        assert_eq!(b.take(a, 1, t0 + Duration::from_millis(1500)), Duration::from_nanos(1_000_000_000 / RATE));
    }

    #[test]
    fn a_budget_refills_at_the_rate_up_to_its_burst() {
        let t0 = Instant::now();
        let b = Budgets::new(RATE, t0);
        let a = ip("192.0.2.1");
        assert_eq!(b.take(a, BURST, t0), Duration::ZERO);
        assert_eq!(b.take(a, 2 * RATE, t0 + secs(2)), Duration::ZERO, "two seconds refill two seconds");
        assert_ne!(b.take(a, 1, t0 + secs(2)), Duration::ZERO, "and no more");
        // a long idle refills to the burst and not past it
        assert_eq!(b.take(a, BURST, t0 + secs(1000)), Duration::ZERO);
        assert_eq!(b.take(a, 1, t0 + secs(1000)), Duration::from_nanos(1_000_000_000 / RATE));
    }

    #[test]
    fn a_deep_debt_is_paid_off_by_a_long_idle() {
        let t0 = Instant::now();
        let b = Budgets::new(RATE, t0);
        let a = ip("192.0.2.1");
        // 100 s of rate charged past the burst, as many queued connections do
        assert_eq!(b.take(a, BURST + 100 * RATE, t0), secs(100));
        assert_eq!(b.take(a, BURST, t0 + secs(108)), Duration::ZERO, "108 s pay it and refill the burst");
        assert_eq!(b.take(a, 1, t0 + secs(108)), Duration::from_nanos(1_000_000_000 / RATE));
    }

    #[test]
    fn addresses_have_their_own_budgets_and_reconnecting_keeps_the_debt() {
        let t0 = Instant::now();
        let b = Budgets::new(RATE, t0);
        let (a, c) = (ip("192.0.2.1"), ip("2001:db8::1"));
        assert_eq!(b.take(a, BURST + RATE, t0), secs(1));
        assert_eq!(b.take(c, BURST, t0), Duration::ZERO, "another address is not charged for the first");
        // a new connection from the first address finds its debt
        assert_eq!(b.take(a, 0, t0 + Duration::from_millis(500)), Duration::from_millis(500));
    }

    #[test]
    fn budgets_back_at_their_burst_are_forgotten_at_a_sweep() {
        let t0 = Instant::now();
        let b = Budgets::new(RATE, t0);
        let (full, partial, owing) = (ip("192.0.2.1"), ip("192.0.2.2"), ip("192.0.2.3"));
        b.take(full, RATE, t0); // full again at 1 s
        b.take(partial, BURST, t0 + secs(5)); // empty at 5 s, full again at 13 s
        b.take(owing, BURST + 100 * RATE, t0); // owes 100 s
        assert_eq!(b.tracked(), 3);
        b.take(ip("198.51.100.1"), 0, t0 + SWEEP_EVERY - Duration::from_nanos(1));
        assert_eq!(b.tracked(), 4, "no sweep before SWEEP_EVERY");
        b.take(ip("198.51.100.2"), 0, t0 + SWEEP_EVERY);
        // swept: `full` and the first zero-charge address, both at their
        // burst; kept: `partial` and `owing`; tracked anew: the address
        // taking now
        assert_eq!(b.tracked(), 3);
        assert_eq!(b.take(owing, 0, t0 + SWEEP_EVERY), secs(90), "100 s owed, 10 s paid");
        assert_ne!(b.take(partial, BURST, t0 + secs(13) - Duration::from_millis(1)), Duration::ZERO);
        let b2 = Budgets::new(RATE, t0);
        b2.take(partial, BURST, t0 + secs(5));
        assert_eq!(b2.take(partial, BURST, t0 + secs(13)), Duration::ZERO, "full again at 13 s");
    }

    #[test]
    fn upload_rate_bounds() {
        for ok in [MIN_UPLOAD_RATE, 262_144, MAX_UPLOAD_RATE] {
            assert_eq!(parse_upload_rate(&ok.to_string()), Ok(ok));
        }
        for bad in [(MIN_UPLOAD_RATE - 1).to_string(), (MAX_UPLOAD_RATE + 1).to_string(), "0".into(), "-1".into(), "".into(), "1k".into(), " 4096".into()] {
            assert!(parse_upload_rate(&bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_client_is_an_ipv4_address_or_an_ipv6_64() {
        assert_eq!(client_key(ip("192.0.2.7")), ip("192.0.2.7"));
        assert_ne!(client_key(ip("192.0.2.7")), client_key(ip("192.0.2.8")));
        assert_eq!(client_key(ip("2001:db8:1:2:aaaa::1")), ip("2001:db8:1:2::"));
        assert_eq!(client_key(ip("2001:db8:1:2:ffff:ffff:ffff:ffff")), ip("2001:db8:1:2::"));
        assert_ne!(client_key(ip("2001:db8:1:2::1")), client_key(ip("2001:db8:1:3::1")));
        assert_eq!(client_key(ip("::ffff:192.0.2.7")), ip("192.0.2.7"));
        let p = Arc::new(PerAddress::default());
        let _held: Vec<_> = (0..3).map(|i| p.take(client_key(ip(&format!("2001:db8::{i}"))), 3).unwrap()).collect();
        assert!(p.take(client_key(ip("2001:db8::ffff")), 3).is_none(), "a fourth address in the /64 is over the cap");
        assert!(p.take(client_key(ip("2001:db8:0:1::1")), 3).is_some(), "the next /64 is another client");
    }

    #[test]
    fn four_addresses_fill_the_shared_slots_but_not_the_reserved_ones() {
        let relay = ip("198.51.100.1");
        let a = Admission::new(Some(relay));
        let held: Vec<_> = (1..=4)
            .flat_map(|i| (0..PER_ADDRESS).map(move |_| ip(&format!("192.0.2.{i}"))))
            .map(|p| a.admit(p).expect("under both caps"))
            .collect();
        assert_eq!(held.len(), MAX_CONNECTIONS);
        assert!(a.admit(ip("192.0.2.5")).is_none(), "a fifth address finds the shared slots full");
        assert!(a.admit(ip("2001:db8::1")).is_none(), "so does an IPv6 client");
        let relay_held: Vec<_> = (0..PER_ADDRESS).map(|_| a.admit(relay).expect("the reserve is the relay's")).collect();
        assert!(a.admit(relay).is_none(), "the relay too holds at most PER_ADDRESS");
        drop(relay_held);
        // without a reserve the relay is one more address and is shut out
        let b = Admission::new(None);
        let _held: Vec<_> = (1..=4)
            .flat_map(|i| (0..PER_ADDRESS).map(move |_| ip(&format!("192.0.2.{i}"))))
            .map(|p| b.admit(p).unwrap())
            .collect();
        assert!(b.admit(relay).is_none());
        // a freed shared slot is taken again
        drop(held);
        assert!(a.admit(ip("192.0.2.5")).is_some());
    }

    #[test]
    fn the_reserve_is_nobody_elses_and_a_v6_reserve_covers_its_64() {
        let a = Admission::new(Some(parse_reserve("2001:db8:5::9").unwrap()));
        let _shared: Vec<_> = (1..=4)
            .flat_map(|i| (0..PER_ADDRESS).map(move |_| ip(&format!("192.0.2.{i}"))))
            .map(|p| a.admit(p).unwrap())
            .collect();
        assert!(a.admit(ip("2001:db8:5:1::9")).is_none(), "another /64 does not take the reserve");
        assert!(a.admit(ip("2001:db8:5::abcd")).is_some(), "the reserved /64 does");
    }

    #[test]
    fn reserve_takes_an_ip_address_only() {
        assert_eq!(parse_reserve("192.0.2.9"), Ok(ip("192.0.2.9")));
        assert_eq!(parse_reserve("2001:db8::5"), Ok(ip("2001:db8::")));
        for bad in ["", "relay.example", "192.0.2.9:8443", "192.0.2.0/24", " 192.0.2.9"] {
            assert!(parse_reserve(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn upstream_must_be_loopback() {
        assert!(parse_upstream("127.0.0.1:8787").is_ok());
        assert!(parse_upstream("[::1]:8787").is_ok());
        assert!(parse_upstream("127.0.0.2:8787").is_ok());
        for bad in ["10.0.0.1:8787", "0.0.0.0:8787", "203.0.113.7:8787", "[::]:8787", "localhost:8787", "127.0.0.1", ""] {
            assert!(parse_upstream(bad).is_err(), "{bad}");
        }
    }
}
