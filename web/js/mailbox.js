// The mailbox directory over Oblivious HTTP, for a web page (CONNECT §3,
// §3.1). Every request goes to one URL, the page's own relay or the route's
// ohttpRelay, and never to the directory. The gateway's key configuration is
// fetched there once with GET and used only when its hash is the route's
// keysHash; each operation is sealed by the binding and POSTed there as
// message/ohttp-req. Redirects are not followed. No request carries
// credentials, a referrer or a cached answer.
import { OhttpRequest, ohttpKeysHash } from "./zeconnect_web.js";

/** Every frame on the wire is this many bytes (§3). */
export const FRAME_LEN = 4096;
/** The one length of an encapsulated answer (§3.1: 32 + 4160 + 16). */
export const ENC_RESPONSE_LEN = 4208;
/** Largest gateway key configuration read (core/src/ohttp.rs MAX_KEYS_LEN). */
export const MAX_KEYS_LEN = 8192;

const TIMEOUT_MS = 15000;

export class MailboxError extends Error {
  /**
   * `status` is the mailbox's HTTP status, or 0 when no mailbox answer
   * arrived. `retry` is true when no answer arrived and the same call may
   * be made again: every operation is safe to repeat (§3).
   */
  constructor(status, what, retry = false) {
    super(`mailbox ${what} failed (${status})`);
    this.status = status;
    this.retry = retry;
  }
}

/**
 * `url`'s status, media type and at most `cap` bytes of body; a longer body
 * reads as empty. Throws when no answer arrives, and for a redirect: a 3xx,
 * or an answer from another URL.
 */
async function fetchCapped(url, init, cap) {
  const r = await fetch(url, {
    ...init,
    credentials: "omit",
    cache: "no-store",
    referrerPolicy: "no-referrer",
    redirect: "error",
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  // An answer a service worker makes itself has no URL.
  if (r.redirected || (r.status >= 300 && r.status < 400) || (r.url && r.url !== new URL(url).href)) {
    r.body?.cancel().catch(() => {});
    throw new TypeError("redirected");
  }
  const type = (r.headers.get("Content-Type") ?? "").split(";")[0].trim().toLowerCase();
  const answer = (body) => ({ status: r.status, type, body });
  if (!r.body) return answer(new Uint8Array(0));
  const chunks = [];
  let n = 0;
  for (const reader = r.body.getReader(); ; ) {
    const { done, value } = await reader.read();
    if (done) break;
    n += value.length;
    if (n > cap) {
      await reader.cancel();
      return answer(new Uint8Array(0));
    }
    chunks.push(value);
  }
  const out = new Uint8Array(n);
  let at = 0;
  for (const c of chunks) {
    out.set(c, at);
    at += c.length;
  }
  return answer(out);
}

function equal(a, b) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
}

// The client's own relay without a trailing "/": an https URL (http for a
// loopback host) with no userinfo, query or fragment.
function checkOwnRelay(relay) {
  let u = null;
  try {
    u = new URL(relay);
  } catch {}
  const local = u?.protocol === "http:" && ["127.0.0.1", "localhost", "[::1]"].includes(u.hostname);
  if (!u || !(u.protocol === "https:" || local) || /[@?#\\\s]/.test(relay)) {
    throw new TypeError("ohttpRelay must be an https URL of a relay");
  }
  return relay.replace(/\/$/, "");
}

/**
 * Mailbox operations for one route `{relay, ohttpRelay, keysHash}`. With
 * `options.ohttpRelay`, the client's own relay, operations go to
 * `{options.ohttpRelay}/{relay}` and never to the route's `ohttpRelay` (§3.1).
 */
export class Mailbox {
  constructor(route, { ohttpRelay } = {}) {
    this.route = route;
    this.target = ohttpRelay === undefined ? route.ohttpRelay : `${checkOwnRelay(ohttpRelay)}/${route.relay}`;
    this.keys = null;
    this.fetchingKeys = null;
  }

  // Fetched once: operations that start together share one GET, and one that
  // failed is tried again by the next operation.
  async gatewayKeys(what) {
    if (this.keys) return this.keys;
    this.fetchingKeys ??= this.fetchKeys(what).finally(() => (this.fetchingKeys = null));
    return this.fetchingKeys;
  }

  async fetchKeys(what) {
    let a;
    try {
      // Through the relay, never from the directory (§3.1).
      a = await fetchCapped(this.target, { headers: { Accept: "application/ohttp-keys" } }, MAX_KEYS_LEN);
    } catch {
      throw new MailboxError(0, `${what} keys`, true);
    }
    // Only the configuration the offer pins is used (§3.1). Another status,
    // or a body of another type, is an error page: no configuration arrived.
    if (a.status !== 200) throw new MailboxError(0, `${what} keys`, true);
    if (!equal(ohttpKeysHash(a.body), this.route.keysHash)) {
      if (a.type !== "application/ohttp-keys") throw new MailboxError(0, `${what} keys`, true);
      throw new MailboxError(0, `${what} keys do not match the offer`);
    }
    return (this.keys = a.body);
  }

  async call(op, id, frame, what) {
    if (id.length !== 16) throw new RangeError("mailbox id must be 16 bytes");
    const keys = await this.gatewayKeys(what);
    const req = new OhttpRequest(keys, this.route.keysHash, op, id, frame);
    let a;
    try {
      a = await fetchCapped(
        this.target,
        { method: "POST", headers: { "Content-Type": "message/ohttp-req" }, body: req.body },
        ENC_RESPONSE_LEN,
      );
    } catch {
      throw new MailboxError(0, what, true);
    }
    // Whatever the relay's status, only an answer that opens under this
    // request's key is a mailbox answer (§3.1); anything else is lost.
    try {
      return req.open(a.body);
    } catch {
      throw new MailboxError(0, what, true);
    } finally {
      req.free();
    }
  }

  /**
   * Stores `frame` at `id`. A 409 means the id already holds a frame (§3):
   * it is read back, and the PUT is reported as stored when the id holds
   * these bytes (an earlier attempt landed) or none (already read and
   * deleted). Other bytes there are another sender's, and refused.
   */
  async put(id, frame) {
    if (frame.length !== FRAME_LEN) throw new RangeError(`frame must be ${FRAME_LEN} bytes`);
    const a = await this.call("put", id, frame, "PUT");
    if (a.status === 201) return;
    if (a.status === 409) {
      const held = await this.get(id);
      if (held === null || equal(held, frame)) return;
      throw new MailboxError(409, "PUT another frame holds this id");
    }
    throw new MailboxError(a.status, "PUT");
  }

  /** The frame at `id`, which stays until `delete`; null when there is none. */
  async get(id) {
    const a = await this.call("get", id, new Uint8Array(0), "GET");
    if (a.status === 404) return null;
    if (a.status !== 200) throw new MailboxError(a.status, "GET");
    if (a.body.length !== FRAME_LEN) throw new MailboxError(200, "GET length");
    return a.body;
  }

  /**
   * Removes the frame at `id`, once it is stored or the session has
   * consumed it (§3). The directory answers 204 whether or not the id held
   * a frame; a 404 is taken as gone.
   */
  async delete(id) {
    const a = await this.call("delete", id, new Uint8Array(0), "DELETE");
    if (a.status === 204 || a.status === 404) return;
    throw new MailboxError(a.status, "DELETE");
  }
}
