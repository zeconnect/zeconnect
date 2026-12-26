//! zeconnect_web_e2e MAILBOX_BIN_DIR PKG_DIR README IMPORT_MAP
//!
//! Runs the first `js` block under README's `## Usage` in headless Chrome
//! (`$CHROME`, default `google-chrome`) as it stands, then that block
//! followed by the first `js` block under `## Access modules`, and plays
//! the wallet with the core. The two blocks are two modules, so the page
//! leaves itself for a second load that runs the access block. MAILBOX_BIN_DIR holds `zeconnect-mailbox` and
//! `zeconnect-ohttp-relay`; PKG_DIR is the unpacked npm package of
//! `web/tools/build.sh` built with `--features dev-relay`, served at `/pkg/`,
//! and IMPORT_MAP the import map naming its entry points. The page, the mailbox and the relay each
//! listen on their own loopback port, so every mailbox call the page makes
//! is a cross-origin fetch. The page is given the address of a [`Front`] for
//! each server: a listener that lists every request it gets and passes it to
//! the real server, so a request to the wrong one is answered as it would be
//! in use, and is seen. The page loses calls to the relay: each is,
//! with chance one in four, never sent, and with chance one in four loses
//! its answer after reaching the mailbox (a fixed-seed draw). Exits 0 when
//! the page paired, waited for the wallet's confirmation, got the wallet's
//! result and the answer to its status query, took a request back, read a
//! result sent before a Revoke it met first, the wallet saw the request the
//! page made, the access block paired view-only, asked for the address and
//! history and logged the wallet's answers, both kinds of lost call
//! happened, a page with a relay of its own used only that one, a redirect
//! and an error page in place of the key configuration were lost answers,
//! no request of the page reached the directory, a second tab got neither
//! the stored session nor a new pairing while the first held the session,
//! and either got it once the other was gone; otherwise 1, naming the step.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use zcash_address::unified::{self, Encoding, Receiver as Rcv, Revision, Uitem};
use zcash_protocol::consensus::NetworkType;
use zeconnect::access::{HistoryAnswer, HistoryEntry, HistoryState, Modules};
use zeconnect::crypto::OsEntropy;
use zeconnect::handshake::WalletPairing;
use zeconnect::messages::*;
use zeconnect::ohttp::{GATEWAY_PATH, Op, encapsulate, keys_hash};
use zeconnect::session::{Event, Session};

type Result<T> = std::result::Result<T, String>;

const TIMEOUT: Duration = Duration::from_secs(180);
const AMOUNT_ZAT: u64 = 10_000;
const TXID: [u8; 32] = [0x42; 32];
const HEIGHT: u32 = 3_000_000;

/// Statuses a relay redirects with in turn. A browser follows none but the
/// last five, and hands a page the first as an answer.
const REDIRECTS: [u16; 6] = [300, 301, 302, 303, 307, 308];

const HARNESS: &str = r#"<!DOCTYPE html>
<meta charset="utf-8">
<script type="importmap">__IMPORT_MAP__</script>
<script type="module">
const report = (kind, value = "") => fetch("/report", { method: "POST", body: kind + "\n" + value });
const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const bytes = (h) => new Uint8Array(h.match(/../g).map((x) => parseInt(x, 16)));
// What `restore` and `pair` give in another tab of this origin, and that tab.
const tab = () => new Promise((resolve, reject) => {
  const w = window.open("/second" + location.search);
  if (!w) return reject(new Error("no second tab"));
  addEventListener("message", (e) => resolve([e.data, w]), { once: true });
});
try {
  const q = new URLSearchParams(location.search);
  // Calls through the relay that get no answer: each call is never sent
  // with chance 1/4, and reaches the mailbox and loses its answer with
  // chance 1/4, drawn from a fixed-seed xorshift32. A fixed period would
  // fault the same call of every retry cycle whose length it divides: a
  // lost PUT is retried as PUT, 409, GET, two calls a cycle.
  const realFetch = globalThis.fetch;
  const faults = { unsent: 0, lost: 0 };
  let seed = 0x2545f491;
  const draw = () => { seed ^= seed << 13; seed ^= seed >>> 17; seed ^= seed << 5; return (seed >>> 0) % 4; };
  globalThis.fetch = async (url, init) => {
    if (String(url) !== q.get("ohttp")) return realFetch(url, init);
    const d = draw();
    if (d === 0) { faults.unsent++; throw new TypeError("no answer (injected)"); }
    const r = await realFetch(url, init);
    if (d === 1) { await r.arrayBuffer(); faults.lost++; throw new TypeError("answer lost (injected)"); }
    return r;
  };
  const { Payee } = await import("@zeconnect/web");
  const { Mailbox } = await import("@zeconnect/web/mailbox");
  const mailbox = new Mailbox({ relay: q.get("relay"), ohttpRelay: q.get("ohttp"), keysHash: bytes(q.get("keysHash")) });
  let saved = null;
  const page = { show: (t) => report("offer", t), confirm: (c) => report("code", c), save: async (b) => { saved = b; }, load: async () => saved, sent: () => {} };
  if (q.has("access")) {
    // The access block runs at import, with this page's `mailbox` and
    // `page`; what it logs is reported, bytes as hex.
    const logs = [];
    console.log = (...a) => logs.push(a.map((x) => (x instanceof Uint8Array ? hex(x) : String(x))).join(" "));
    Object.assign(globalThis, { mailbox, page });
    await import("./pkg/access.js");
    await report("access", logs.join("\n"));
    const [unsent, lost] = q.get("access").split(" ").map(Number);
    await report("done", `${unsent + faults.unsent} ${lost + faults.lost}`);
    throw null; // the page is done
  }
  const { pair, restore, pay, status, withdraw } = await import("./pkg/usage.js");
  // Another tab comes first and this one is refused until it is closed.
  const [first, early] = await tab();
  const refused = await pair(mailbox, "Example App", 50000000n, page).then(() => "paired", (e) => e.message);
  early.close();
  while ((await navigator.locks.query()).held.length) await new Promise((r) => setTimeout(r, 50));
  await report("first tab", `${first}; ${refused}`);
  const session = await pair(mailbox, "Example App", 50000000n, page);
  const r = await pay(session, mailbox, [new Payee(q.get("address"), BigInt(q.get("zat")), "Example")], page);
  await report("result", `${r.status} ${hex(r.txid)} ${hex(r.requestId)}`);
  // Another tab is refused while this one runs the session.
  const [second, late] = await tab();
  late.close();
  await report("second tab", second);
  const live = await restore(page);
  const s = await status(live, mailbox, r.requestId, page);
  await report("status", `${s.status} ${s.height} ${hex(s.txid)}`);
  // A request taken back once it is sent; then one whose result the wallet
  // sends in epoch 1 before it revokes on epoch 0's chain, and what the page
  // reads after it.
  const one = () => [new Payee(q.get("address"), BigInt(q.get("zat")))];
  const back = await pay(live, mailbox, one(), { ...page, sent: (id) => withdraw(live, mailbox, id, page) });
  await report("withdrawn", `${back.status} ${back.reason}`);
  const last = await pay(live, mailbox, one(), {
    ...page,
    sent: async () => {
      const offer = live.startRekey(BigInt(Math.floor(Date.now() / 1000)));
      await page.save(live.toBytes());
      const again = async (op) => {
        for (;;) {
          try { return await op(); } catch (e) { if (!e.retry) throw e; }
        }
      };
      await again(() => mailbox.put(offer.id, offer.frame));
      // the Revoke, put last, is the second id: the accept is the first
      const revoke = live.pollLists(2n).current[1];
      while (!(await again(() => mailbox.get(revoke)))) await new Promise((r) => setTimeout(r, 500));
    },
  });
  await report("last", `${last.status} ${hex(last.txid)}`);
  await report("ended", await pay(live, mailbox, one(), page).then((r) => r.status, (e) => e.message));
  // A key configuration other than the offer's is refused, not retried.
  const other = bytes(q.get("keysHash"));
  other[0] ^= 1;
  try {
    await new Mailbox({ relay: q.get("relay"), ohttpRelay: q.get("ohttp"), keysHash: other }).get(new Uint8Array(16));
    await report("mismatch", "used");
  } catch (e) {
    await report("mismatch", `retry ${e.retry}`);
  }
  // One GET, and what a second one gives on the same client.
  const twice = async (ohttpRelay, options) => {
    const m = new Mailbox({ relay: q.get("relay"), ohttpRelay, keysHash: bytes(q.get("keysHash")) }, options);
    const id = crypto.getRandomValues(new Uint8Array(16));
    const once = () => m.get(id).then(String, (e) => `${e.constructor.name} ${e.status} ${e.retry}`);
    return `${await once()}, ${await once()}`;
  };
  // The page's own relay, with and without a trailing "/": every operation,
  // and no use of the route's relay when it is down.
  const own = [];
  for (const base of [q.get("own"), q.get("own") + "/"]) {
    const m = new Mailbox({ relay: q.get("relay"), ohttpRelay: q.get("unused"), keysHash: bytes(q.get("keysHash")) }, { ohttpRelay: base });
    const id = crypto.getRandomValues(new Uint8Array(16));
    const frame = new Uint8Array(4096).fill(7);
    await m.put(id, frame);
    own.push(hex(await m.get(id)) === hex(frame));
    await m.delete(id);
    own.push(await m.get(id));
  }
  own.push(await twice(q.get("unused"), { ohttpRelay: q.get("faulty") + "/down" }));
  for (const bad of ["", "ohttp.example", "http://ohttp.example", "https://o.example/?a"]) {
    try { new Mailbox(mailbox.route, { ohttpRelay: bad }); own.push(`${bad} taken`); } catch (e) { own.push(e.name); }
  }
  await report("own", own.join("; "));
  for (const path of q.get("cases").split(" ")) await report("case", `${path}: ${await twice(q.get("faulty") + path)}`);
  // The next load of this page gets the lock this one lets go.
  q.set("access", `${faults.unsent} ${faults.lost}`);
  location.search = q;
} catch (e) {
  if (e) await report("error", String(e.stack || e));
}
</script>
"#;

/// Another tab: what `restore` gives, what `pair` gives with a mailbox that
/// stops it at its first PUT, and how often either read the stored session.
const SECOND: &str = r#"<!DOCTYPE html>
<meta charset="utf-8">
<script type="importmap">__IMPORT_MAP__</script>
<script type="module">
const q = new URLSearchParams(location.search);
const tried = (f) => f().then(String, (e) => e.message);
let read = 0;
try {
  const { pair, restore } = await import("./pkg/usage.js");
  const page = { load: async () => { read++; return null; }, show: () => {}, confirm: () => {}, save: async () => {} };
  const route = { relay: q.get("relay"), ohttpRelay: q.get("ohttp"), keysHash: new Uint8Array(32) };
  const mailbox = { route, put: async () => { throw new Error("sent"); } };
  const got = [await tried(() => restore(page)), await tried(() => pair(mailbox, "Example App", 1n, page))];
  opener.postMessage(`${got.join(", ")}, read ${read}`);
} catch (e) {
  opener.postMessage(`failed: ${e}`);
}
</script>
"#;

struct Kill(Child);
impl Drop for Kill {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Starts `cmd`, whose listen address is `127.0.0.1:0`, and returns it with
/// the port it bound: the one named by the `… on 127.0.0.1:<port>` line it
/// prints on stderr once it holds the port. Its other stderr is read and
/// dropped, so a full pipe never stalls it.
fn bound(cmd: &mut Command, name: &str) -> Result<(Child, u16)> {
    let mut c = cmd.stderr(Stdio::piped()).spawn().map_err(|e| format!("{name}: {e}"))?;
    let mut err = BufReader::new(c.stderr.take().ok_or(format!("no {name} stderr"))?);
    let mut seen = String::new();
    loop {
        let mut line = String::new();
        if err.read_line(&mut line).map_err(|e| e.to_string())? == 0 {
            let _ = c.kill();
            let _ = c.wait();
            return Err(format!("{name} exited before it listened: {seen:?}"));
        }
        let port =
            line.split_once(" on 127.0.0.1:").and_then(|(_, r)| r.split(|ch: char| !ch.is_ascii_digit()).next()?.parse().ok());
        if let Some(port) = port {
            std::thread::spawn(move || std::io::copy(&mut err, &mut std::io::sink()));
            return Ok((c, port));
        }
        seen.push_str(&line);
    }
}

/// The first ```js block after the line `heading`.
fn js_block(readme: &str, heading: &str) -> Result<String> {
    let at = readme.find(&format!("\n{heading}\n")).ok_or(format!("README has no {heading}"))?;
    let rest = &readme[at..];
    let start = rest.find("```js\n").ok_or(format!("{heading} has no js block"))? + "```js\n".len();
    let len = rest[start..].find("\n```").ok_or("unterminated js block")?;
    Ok(rest[start..start + len + 1].to_owned())
}

/// The README modules the page imports: `usage.js`, and `access.js`, the
/// access block after the Usage block whose functions it calls.
struct Blocks {
    usage: String,
    access: String,
}

/// The harness and [`SECOND`], each with the import map.
struct Pages {
    harness: String,
    second: String,
}

/// Serves the harness at `/`, [`SECOND`] at `/second`, the README blocks at `/pkg/usage.js` and
/// `/pkg/access.js`, the files of `pkg`, and takes the page's reports at
/// `POST /report`.
fn serve_page(listener: TcpListener, pkg: PathBuf, page: Pages, blocks: Blocks, reports: Sender<(String, String)>) {
    let (page, blocks) = (Arc::new(page), Arc::new(blocks));
    for stream in listener.incoming().flatten() {
        let (pkg, page, blocks, reports) = (pkg.clone(), page.clone(), blocks.clone(), reports.clone());
        std::thread::spawn(move || {
            let _ = answer(stream, &pkg, &page, &blocks, &reports);
        });
    }
}

struct Request {
    method: String,
    path: String,
    content_type: String,
    body: Vec<u8>,
}

fn read_request(s: &TcpStream) -> std::io::Result<Request> {
    let mut r = BufReader::new(s.try_clone()?);
    let mut line = String::new();
    r.read_line(&mut line)?;
    let mut parts = line.split_whitespace();
    let (method, path) = (parts.next().unwrap_or("").to_owned(), parts.next().unwrap_or("").to_owned());
    let (mut len, mut content_type) = (0usize, String::new());
    loop {
        let mut h = String::new();
        if r.read_line(&mut h)? == 0 || h == "\r\n" {
            break;
        }
        if let Some(v) = h.to_ascii_lowercase().strip_prefix("content-length:") {
            len = v.trim().parse().unwrap_or(0);
        }
        if let Some(v) = h.to_ascii_lowercase().strip_prefix("content-type:") {
            content_type = v.trim().to_owned();
        }
    }
    let mut body = vec![0u8; len.min(1 << 20)];
    r.read_exact(&mut body)?;
    Ok(Request { method, path, content_type, body })
}

/// What a [`Front`] does with a request.
enum Reply {
    /// Passes it to the server at this URL and returns its answer.
    Pass(String),
    /// Passes it on, and returns the answer under this status with a
    /// `Location`.
    Redirect(String, u16, String),
    /// Answers this status, content type and body itself.
    Say(u16, &'static str, &'static str),
}

/// A listener the page can reach, in front of a real server.
struct Front {
    origin: String,
    /// Every request as `METHOD path`, CORS preflights included.
    seen: Arc<Mutex<Vec<String>>>,
}

impl Front {
    /// `reply` is given the method, the path and how many earlier requests
    /// had both.
    fn start(agent: &ureq::Agent, reply: impl Fn(&str, &str, usize) -> Reply + Send + Sync + 'static) -> Result<Front> {
        let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
        let origin = format!("http://{}", listener.local_addr().map_err(|e| e.to_string())?);
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (agent, log, reply) = (agent.clone(), seen.clone(), Arc::new(reply));
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let (agent, log, reply) = (agent.clone(), log.clone(), reply.clone());
                std::thread::spawn(move || {
                    let _ = front_answer(stream, &agent, &log, &*reply);
                });
            }
        });
        Ok(Front { origin, seen })
    }

    fn seen(&self) -> Vec<String> {
        self.seen.lock().map(|s| s.clone()).unwrap_or_default()
    }
}

fn front_answer(
    mut s: TcpStream,
    agent: &ureq::Agent,
    log: &Mutex<Vec<String>>,
    reply: &impl Fn(&str, &str, usize) -> Reply,
) -> std::io::Result<()> {
    let r = read_request(&s)?;
    if r.method.is_empty() {
        return Ok(()); // a connection opened and not used
    }
    let line = format!("{} {}", r.method, r.path);
    let earlier = {
        let mut log = log.lock().map_err(|_| std::io::Error::other("log"))?;
        let n = log.iter().filter(|l| **l == line).count();
        log.push(line);
        n
    };
    // CORS as mailbox/src/http.rs answers it.
    if r.method == "OPTIONS" {
        return s.write_all(
            b"HTTP/1.1 204 No Content\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: GET, POST\r\n\
              Access-Control-Allow-Headers: content-type\r\nConnection: close\r\n\r\n",
        );
    }
    let pass = |url: &str| -> std::result::Result<(u16, String, Vec<u8>), ureq::Error> {
        let mut a = if r.method == "GET" {
            agent.get(url).call()?
        } else {
            agent.post(url).header("Content-Type", &r.content_type).send(&r.body[..])?
        };
        let ctype = a.headers().get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("text/plain").to_owned();
        Ok((a.status().as_u16(), ctype, a.body_mut().read_to_vec()?))
    };
    let failed = |_| (502, "text/plain".to_owned(), Vec::new());
    let (status, ctype, out, location) = match reply(&r.method, &r.path, earlier) {
        Reply::Pass(url) => {
            let (st, ct, b) = pass(&url).unwrap_or_else(failed);
            (st, ct, b, String::new())
        }
        Reply::Redirect(url, status, to) => {
            let (_, ct, b) = pass(&url).unwrap_or_else(failed);
            (status, ct, b, format!("Location: {to}\r\n"))
        }
        Reply::Say(st, ct, b) => (st, ct.to_owned(), b.as_bytes().to_vec(), String::new()),
    };
    write!(
        s,
        "HTTP/1.1 {status} Answer\r\nAccess-Control-Allow-Origin: *\r\nContent-Type: {ctype}\r\n{location}Content-Length: {}\r\nConnection: close\r\n\r\n",
        out.len()
    )?;
    s.write_all(&out)
}

fn answer(mut s: TcpStream, pkg: &Path, page: &Pages, blocks: &Blocks, reports: &Sender<(String, String)>) -> std::io::Result<()> {
    let Request { method, path, body, .. } = read_request(&s)?;
    let path = path.split('?').next().unwrap_or("");
    let (status, ctype, out): (&str, &str, Vec<u8>) = match (method.as_str(), path) {
        ("GET", "/") => ("200 OK", "text/html", page.harness.as_bytes().to_vec()),
        ("GET", "/second") => ("200 OK", "text/html", page.second.as_bytes().to_vec()),
        ("GET", "/pkg/usage.js") => ("200 OK", "text/javascript", blocks.usage.as_bytes().to_vec()),
        ("GET", "/pkg/access.js") => ("200 OK", "text/javascript", blocks.access.as_bytes().to_vec()),
        ("POST", "/report") => {
            let text = String::from_utf8_lossy(&body).into_owned();
            let (kind, value) = text.split_once('\n').unwrap_or((&text, ""));
            let _ = reports.send((kind.to_owned(), value.to_owned()));
            ("204 No Content", "text/plain", Vec::new())
        }
        ("GET", p) => match p.strip_prefix("/pkg/").filter(|n| !n.is_empty() && !n.contains(['/', '\\']) && !n.starts_with('.')) {
            Some(name) => match std::fs::read(pkg.join(name)) {
                Ok(b) if name.ends_with(".wasm") => ("200 OK", "application/wasm", b),
                Ok(b) if name.ends_with(".js") => ("200 OK", "text/javascript", b),
                _ => ("404 Not Found", "text/plain", Vec::new()),
            },
            None => ("404 Not Found", "text/plain", Vec::new()),
        },
        _ => ("404 Not Found", "text/plain", Vec::new()),
    };
    write!(s, "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", out.len())?;
    s.write_all(&out)
}

/// The wallet's mailbox client, through the relay like the page's.
struct Net {
    agent: ureq::Agent,
    relay: String,
    keys: Vec<u8>,
    hash: [u8; 32],
}

impl Net {
    fn call(&self, op: Op, id: &[u8; 16], frame: &[u8]) -> Result<(u16, Vec<u8>)> {
        let (req, key) = encapsulate(&self.keys, &self.hash, op, id, frame).map_err(|e| format!("{e:?}"))?;
        let mut r = self
            .agent
            .post(&self.relay)
            .header("Content-Type", "message/ohttp-req")
            .send(&req[..])
            .map_err(|e| e.to_string())?;
        let body = r.body_mut().read_to_vec().map_err(|e| e.to_string())?;
        key.open_mailbox(&body).map_err(|e| format!("{e:?}"))
    }
    fn put(&self, id: &[u8; 16], frame: &[u8]) -> Result<()> {
        match self.call(Op::Put, id, frame)?.0 {
            201 => Ok(()),
            s => Err(format!("wallet PUT answered {s}")),
        }
    }
    /// GET then DELETE: the wallet here keeps what it read in memory.
    fn take(&self, id: &[u8; 16]) -> Result<Option<Vec<u8>>> {
        let (status, body) = self.call(Op::Get, id, &[])?;
        if status != 200 {
            return Ok(None);
        }
        self.call(Op::Delete, id, &[])?;
        Ok(Some(body))
    }
    fn wait(&self, id: &[u8; 16], end: Instant, what: &str) -> Result<Vec<u8>> {
        while Instant::now() < end {
            if let Some(f) = self.take(id)? {
                return Ok(f);
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        Err(format!("no {what} from the page"))
    }
    fn next_event(&self, s: &mut Session, end: Instant, what: &str) -> Result<Event> {
        while Instant::now() < end {
            for id in s.poll_ids(4) {
                if let Some(f) = self.take(&id)? {
                    return s.receive(&id, &f, &mut OsEntropy).map_err(|e| format!("{e:?}"));
                }
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        Err(format!("no {what} from the page"))
    }
}

/// Pairs as a wallet declaring `caps` with the page's next offer, and
/// returns the wallet's session once the page shows the same code.
fn pair_wallet(net: &Net, reports: &Receiver<(String, String)>, caps: u32, end: Instant) -> Result<Session> {
    let offer = expect(reports, "offer", end)?;
    println!("page: offer shown");
    let hello = WalletHello { wallet_name: "Example Wallet".into(), network: Network::Test, caps, max_payments: 0 };
    let mut wp = WalletPairing::from_offer_text(&offer, now(), hello).map_err(|e| format!("offer: {e:?}"))?;
    if wp.route().keys_hash != net.hash {
        return Err("the offer names another gateway configuration".into());
    }
    let m0 = net.wait(&wp.msg0_id(), end, "message 0")?;
    let m1 = wp.on_msg0(&m0, now(), &mut OsEntropy).map_err(|e| format!("message 0: {e:?}"))?;
    net.put(&m1.id, &m1.frame)?;
    let m2 = net.wait(&wp.msg2_id(), end, "message 2")?;
    let paired = wp.on_msg2(&m2, now()).map_err(|e| format!("message 2: {e:?}"))?;
    let code = expect(reports, "code", end)?;
    if code != paired.confirmation_code {
        return Err(format!("the page shows {code}, the wallet {}", paired.confirmation_code));
    }
    println!("paired: both sides show {code}");
    Ok(paired.session)
}

fn expect(reports: &Receiver<(String, String)>, kind: &str, end: Instant) -> Result<String> {
    let left = end.saturating_duration_since(Instant::now());
    match reports.recv_timeout(left) {
        Ok((k, v)) if k == kind => Ok(v),
        Ok((k, v)) if k == "error" => Err(format!("the page failed: {v}")),
        Ok((k, v)) => Err(format!("the page reported {k} {v}, want {kind}")),
        Err(_) => Err(format!("the page reported no {kind}")),
    }
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn run() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [bins, pkg, readme, import_map] = &args[..] else {
        return Err("usage: zeconnect_web_e2e MAILBOX_BIN_DIR PKG_DIR README IMPORT_MAP".into());
    };
    let import_map = std::fs::read_to_string(import_map).map_err(|e| format!("{import_map}: {e}"))?;
    if import_map.contains('<') {
        return Err("the import map holds markup".into());
    }
    let page = Pages {
        harness: HARNESS.replace("__IMPORT_MAP__", &import_map),
        second: SECOND.replace("__IMPORT_MAP__", &import_map),
    };
    let readme = std::fs::read_to_string(readme).map_err(|e| format!("{readme}: {e}"))?;
    let usage = js_block(&readme, "## Usage")?;
    let access = usage.clone() + &js_block(&readme, "## Access modules: explorers, dapps, sign-in")?;
    let blocks = Blocks { usage, access };
    let chrome = std::env::var("CHROME").unwrap_or_else(|_| "google-chrome".into());
    let end = Instant::now() + TIMEOUT;

    let mut mailbox = Command::new(Path::new(bins).join("zeconnect-mailbox"));
    let (mut m, mp) = bound(mailbox.arg("127.0.0.1:0").stdout(Stdio::piped()), "zeconnect-mailbox")?;
    let mut line = String::new();
    BufReader::new(m.stdout.take().ok_or("no mailbox stdout")?).read_line(&mut line).map_err(|e| e.to_string())?;
    let _mailbox = Kill(m);
    let printed = line.trim().strip_prefix("keys_hash ").ok_or(format!("mailbox printed {line:?}"))?.to_owned();
    let gateway = format!("http://127.0.0.1:{mp}{GATEWAY_PATH}");
    let mut relay = Command::new(Path::new(bins).join("zeconnect-ohttp-relay"));
    let (relay, rp) = bound(relay.args(["127.0.0.1:0".to_owned(), gateway.clone()]), "zeconnect-ohttp-relay")?;
    let _relay = Kill(relay);
    let relay = format!("http://127.0.0.1:{rp}/");

    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(15)))
        .build()
        .into();
    let keys = agent.get(&gateway).call().map_err(|e| e.to_string())?.body_mut().read_to_vec().map_err(|e| e.to_string())?;
    if hex(&keys_hash(&keys)) != printed {
        return Err("the gateway serves another configuration than the one printed".into());
    }

    let net_agent = agent.clone();
    let page_listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let page_port = page_listener.local_addr().map_err(|e| e.to_string())?.port();
    let (tx, reports) = channel();
    let pkg = PathBuf::from(pkg);
    std::thread::spawn(move || serve_page(page_listener, pkg, page, blocks, tx));

    let address = unified::Address::try_from_items(Revision::R0, vec![Uitem::Data(Rcv::Orchard([7; 43]))])
        .map_err(|e| e.to_string())?
        .encode(&NetworkType::Test);
    // What the page reaches: the directory, the offer's relay, a relay of the
    // page's own open to any directory (§3.1), a route's relay that an own
    // relay replaces, and a relay that misbehaves by path.
    let up = format!("http://127.0.0.1:{mp}");
    let directory = Front::start(&net_agent, move |_, path, _| Reply::Pass(format!("{up}{path}")))?;
    let to = relay.clone();
    let offered = Front::start(&net_agent, move |_, _, _| Reply::Pass(to.clone()))?;
    let (to, want) = (gateway.clone(), format!("/{}", directory.origin));
    let own = Front::start(&net_agent, move |_, path, _| {
        if path == want { Reply::Pass(to.clone()) } else { Reply::Say(404, "text/plain", "") }
    })?;
    let to = relay.clone();
    let unused = Front::start(&net_agent, move |_, _, _| Reply::Pass(to.clone()))?;
    let (to, elsewhere) = (relay.clone(), format!("{}{GATEWAY_PATH}", directory.origin));
    let faulty = Front::start(&net_agent, move |method, path, earlier| {
        let pass = || Reply::Pass(to.clone());
        let mut parts = path.trim_start_matches('/').split('/');
        match (parts.next().unwrap_or(""), method) {
            ("down", _) => Reply::Say(502, "text/plain", ""),
            ("GET" | "POST", m) if path[1..].starts_with(m) => {
                let status = parts.next().and_then(|s| s.parse().ok()).unwrap_or(307);
                Reply::Redirect(to.clone(), status, elsewhere.clone())
            }
            ("empty", "GET") if earlier == 0 => Reply::Say(502, "text/plain", ""),
            ("html", "GET") if earlier == 0 => Reply::Say(200, "text/html", "<html>"),
            ("other", "GET") => Reply::Say(200, "application/ohttp-keys", "another configuration"),
            _ => pass(),
        }
    })?;
    let redirects = ["GET", "POST"].iter().flat_map(|m| REDIRECTS.map(|s| format!("/{m}/{s}")));
    let cases: Vec<String> = redirects.chain(["/empty", "/html", "/other", "/plain"].map(String::from)).collect();
    let url = format!(
        "http://127.0.0.1:{page_port}/?relay={}&ohttp={}/&own={}&unused={}/&faulty={}&cases={}&keysHash={printed}&address={address}&zat={AMOUNT_ZAT}",
        directory.origin,
        offered.origin,
        own.origin,
        unused.origin,
        faulty.origin,
        cases.join("+")
    );
    let profile = std::env::temp_dir().join(format!("zeconnect-web-e2e-{}", std::process::id()));
    let _chrome = Kill(
        Command::new(&chrome)
            .args(["--headless=new", "--no-sandbox", "--disable-gpu", "--no-first-run", "--no-default-browser-check"])
            // the page opens its second tab without a click
            .arg("--disable-popup-blocking")
            .arg(format!("--user-data-dir={}", profile.display()))
            .arg(&url)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("{chrome}: {e}"))?,
    );

    let net = Net { agent, relay, hash: keys_hash(&keys), keys };
    const ELSEWHERE: &str = "already open in another tab";
    let got = expect(&reports, "first tab", end)?;
    let want = format!("null, sent, read 1; {ELSEWHERE}");
    if got != want {
        return Err(format!("a tab, then this one while that was open, got {got:?}, want {want:?}"));
    }
    let mut w = pair_wallet(&net, &reports, CAP_MULTI_RECIPIENT | CAP_NU63 | CAP_QUERIES | CAP_LIFECYCLE, end)?;
    // no request before the wallet says the person confirmed (§6.7)
    std::thread::sleep(Duration::from_secs(3));
    for id in w.poll_ids(4) {
        if net.call(Op::Get, &id, &[])?.0 == 200 {
            return Err("the page sent a frame before the wallet confirmed the pairing".into());
        }
    }
    let out = w.confirm_pairing().map_err(|e| format!("{e:?}"))?;
    net.put(&out.id, &out.frame)?;

    // The request, and the wallet's result.
    let Event::PaymentRequest { request_id, payments, expires, .. } = net.next_event(&mut w, end, "payment request")? else {
        return Err("the wallet received something other than a payment request".into());
    };
    if payments.len() != 1 || payments[0].address != address || payments[0].amount_zat != AMOUNT_ZAT {
        return Err(format!("the wallet was asked for {payments:?}"));
    }
    if !(now() + 800..=now() + 900).contains(&expires) {
        return Err(format!("the request ends at {expires}, want 15 minutes from now"));
    }
    println!("wallet: asked for {AMOUNT_ZAT} zat to the page's payee");
    let result = PaymentResult { request_id, status: ResultStatus::Broadcast, txid: TXID, reason: String::new() };
    let out = w.send_result(&result).map_err(|e| format!("{e:?}"))?;
    net.put(&out.id, &out.frame)?;
    let got = expect(&reports, "result", end)?;
    let want = format!("broadcast {} {}", hex(&TXID), hex(&request_id));
    if got != want {
        return Err(format!("the page read the result as {got}, want {want}"));
    }
    println!("page: result {got}");
    let got = expect(&reports, "second tab", end)?;
    let want = format!("{ELSEWHERE}, {ELSEWHERE}, read 0");
    if got != want {
        return Err(format!("a second tab got {got:?}, want {want:?}"));
    }
    println!("second tab: refused while the first runs the session");

    // The status query from the restored session, and the wallet's answer.
    let Event::RequestStatusQuery(q) = net.next_event(&mut w, end, "status query")? else {
        return Err("the wallet received something other than a status query".into());
    };
    if q.request_id != request_id {
        return Err("the status query names another request".into());
    }
    let answer = RequestStatusAnswer { query_id: q.query_id, request_id, state: RequestState::Mined, txid: TXID, height: HEIGHT, swap: None };
    let out = w.answer_request_status(&answer).map_err(|e| format!("{e:?}"))?;
    net.put(&out.id, &out.frame)?;
    let got = expect(&reports, "status", end)?;
    let want = format!("mined {HEIGHT} {}", hex(&TXID));
    if got != want {
        return Err(format!("the page read the status as {got}, want {want}"));
    }
    println!("page: status {got}");

    // A request taken back.
    let Event::PaymentRequest { request_id, .. } = net.next_event(&mut w, end, "request to withdraw")? else {
        return Err("the wallet received something other than a second payment request".into());
    };
    let got = net.next_event(&mut w, end, "withdrawal")?;
    if got != (Event::RequestWithdrawn { request_id, swap: false }) {
        return Err(format!("the wallet received {got:?}, want the withdrawal"));
    }
    let result = PaymentResult { request_id, status: ResultStatus::NotBuilt, txid: [0; 32], reason: "withdrawn".into() };
    let out = w.send_result(&result).map_err(|e| format!("{e:?}"))?;
    net.put(&out.id, &out.frame)?;
    let got = expect(&reports, "withdrawn", end)?;
    if got != "notBuilt withdrawn" {
        return Err(format!("the page read the withdrawn request as {got}"));
    }
    println!("page: withdrawn request {got}");

    // A result in epoch 1 and a Revoke in epoch 0 (§5.4). The page reads
    // nothing until the Revoke, put last, is there.
    let Event::PaymentRequest { request_id, .. } = net.next_event(&mut w, end, "last request")? else {
        return Err("the wallet received something other than a third payment request".into());
    };
    let Event::Rekeyed { reply: Some(accept), .. } = net.next_event(&mut w, end, "rekey offer")? else {
        return Err("the wallet received something other than a rekey offer".into());
    };
    let result = PaymentResult { request_id, status: ResultStatus::Broadcast, txid: TXID, reason: String::new() };
    let result = w.send_result(&result).map_err(|e| format!("{e:?}"))?;
    let revoke = w.revoke().map_err(|e| format!("{e:?}"))?;
    for out in [result, accept, revoke] {
        net.put(&out.id, &out.frame)?;
    }
    let got = expect(&reports, "last", end)?;
    if got != format!("broadcast {}", hex(&TXID)) {
        return Err(format!("the page read the result sent before the Revoke as {got}"));
    }
    let got = expect(&reports, "ended", end)?;
    if got != "the wallet revoked the session" {
        return Err(format!("after the Revoke the page got {got}"));
    }
    println!("page: result read before the Revoke ended the session");
    let mismatch = expect(&reports, "mismatch", end)?;
    if mismatch != "retry false" {
        return Err(format!("a key configuration other than the offer's gave {mismatch}, want a refusal not to retry"));
    }
    println!("page: other key configuration refused, not retried");

    let got = expect(&reports, "own", end)?;
    let lost = "MailboxError 0 true";
    let want = format!("true; ; true; ; {}; TypeError; TypeError; TypeError; TypeError", [lost, lost].join(", "));
    if got != want {
        return Err(format!("with a relay of its own the page got {got:?}, want {want:?}"));
    }
    for case in &cases {
        let got = expect(&reports, "case", end)?;
        let want = match case.as_str() {
            "/other" => "MailboxError 0 false, MailboxError 0 false".to_owned(),
            "/empty" | "/html" => format!("{lost}, null"),
            "/plain" => "null, null".to_owned(),
            _ => format!("{lost}, {lost}"),
        };
        if got != format!("{case}: {want}") {
            return Err(format!("a relay answering {case} gave the page {got:?}, want {want:?}"));
        }
    }
    println!("page: {} relay answers taken as they should be", cases.len());

    // The access block: a view-only pairing, the grant it asks for, the
    // address and a page of history.
    let mut v = pair_wallet(&net, &reports, CAP_ACCESS | CAP_VIEW_ONLY, end)?;
    if v.app_hello().max_zat != 0 || !v.is_view_only() {
        return Err(format!("the access block paired with max_zat {}, want a view-only pairing", v.app_hello().max_zat));
    }
    let since = now();
    let Event::AccessRequest(req) = net.next_event(&mut v, end, "access request")? else {
        return Err("the wallet received something other than an access request".into());
    };
    let asked = Modules::ADDRESS.union(Modules::APP_HISTORY);
    if req.modules != asked {
        return Err(format!("the page asked for modules {}, want {}", req.modules.bits(), asked.bits()));
    }
    let supported = asked.union(Modules::SIGN_IN);
    let out = v.grant_access(Some(req.request_id), supported, asked, 0).map_err(|e| format!("{e:?}"))?;
    net.put(&out.id, &out.frame)?;
    println!("wallet: granted address and appHistory");
    let Event::AddressQuery(q) = net.next_event(&mut v, end, "address query")? else {
        return Err("the wallet received something other than an address query".into());
    };
    let out = v.answer_address(q.query_id, &address).map_err(|e| format!("{e:?}"))?;
    net.put(&out.id, &out.frame)?;
    let Event::HistoryQuery { query, full: false } = net.next_event(&mut v, end, "history query")? else {
        return Err("the wallet received something other than an appHistory query".into());
    };
    if query.cursor != 0 {
        return Err(format!("the page asked for history from cursor {}, want 0", query.cursor));
    }
    let expired = [0x43; 32];
    let entries = vec![
        HistoryEntry { txid: TXID, state: HistoryState::Mined, height: HEIGHT, time: since, in_zat: AMOUNT_ZAT, out_zat: 0 },
        HistoryEntry { txid: expired, state: HistoryState::Expired, height: 0, time: since, in_zat: 0, out_zat: AMOUNT_ZAT },
    ];
    let answer = HistoryAnswer { query_id: query.query_id, read: true, since, next: 0, entries };
    let out = v.answer_history(&answer).map_err(|e| format!("{e:?}"))?;
    net.put(&out.id, &out.frame)?;
    let got = expect(&reports, "access", end)?;
    let want = format!("{address}\n{} mined {AMOUNT_ZAT} 0\n{} expired 0 {AMOUNT_ZAT}", hex(&TXID), hex(&expired));
    if got != want {
        return Err(format!("the access block logged {got:?}, want {want:?}"));
    }
    println!("page: access block logged the address and {} history entries", answer.entries.len());

    let faults = expect(&reports, "done", end)?;
    let (unsent, lost) = faults.split_once(' ').unwrap_or(("0", "0"));
    if unsent == "0" || lost == "0" {
        return Err(format!("the page injected no fault of one kind (unsent {unsent}, lost {lost})"));
    }
    println!("page: retried {unsent} unsent and {lost} lost calls");
    for (front, what) in [(&directory, "the directory"), (&unused, "the route's relay in place of its own")] {
        if let [first, ..] = &front.seen()[..] {
            return Err(format!("the page sent {} requests to {what}, the first {first}", front.seen().len()));
        }
    }
    let through_own = format!(" /{}", directory.origin);
    let seen = own.seen();
    if seen.is_empty() || !seen.iter().all(|l| l.ends_with(&through_own)) {
        return Err(format!("the page's own relay saw {seen:?}"));
    }
    println!("page: {} requests to the offer's relay, {} to its own, none to the directory", offered.seen().len(), seen.len());
    let _ = std::fs::remove_dir_all(&profile);
    Ok(())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("e2e: {e}");
        std::process::exit(1);
    }
    println!("e2e: passed");
}
