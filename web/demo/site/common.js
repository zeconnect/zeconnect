// Shared by the demo's pages: the mailbox route, retries, and hex.

/** The deployed route; `?relay=&ohttp=&keysHash=` replace it (tests use a local mailbox). */
export function route() {
  const q = new URLSearchParams(location.search);
  return {
    relay: q.get("relay") ?? "https://mailbox.splitz.fyi:8443",
    ohttpRelay: q.get("ohttp") ?? "https://relay.splitz.fyi:8443/",
    keysHash: unhex(q.get("keysHash") ?? "04b1284f85b6c23b5eb109635acee4423efeffd32b9133961aa15968067da3a3"),
  };
}

/** The route's query string, carried to the pages the demo links to. */
export const routeQuery = () => location.search;

/** A whole number of seconds from the query string (1..3600), else `fallback`. */
export function seconds(name, fallback) {
  const v = new URLSearchParams(location.search).get(name);
  return v !== null && /^[1-9][0-9]{0,3}$/.test(v) && Number(v) <= 3600 ? BigInt(v) : fallback;
}

export const now = () => BigInt(Math.floor(Date.now() / 1000));
export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
export const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
export const unhex = (h) => Uint8Array.from(h.match(/../g) ?? [], (x) => parseInt(x, 16));
export const shortId = (b) => { const h = hex(b); return `${h.slice(0, 4)}…${h.slice(-4)}`; };
export const same = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

/** A mailbox call that got no answer is made again (every mailbox operation may be repeated, CONNECT §3). */
export async function retry(call) {
  for (;;) {
    try {
      return await call();
    } catch (e) {
      if (!e.retry) throw e;
      await sleep(1000);
    }
  }
}

/** Waits for the frame at `id`; null once `until` (Unix seconds, optional) has passed. */
export async function waitFor(mailbox, id, until) {
  for (;;) {
    const frame = await retry(() => mailbox.get(id));
    if (frame) return frame;
    if (until !== undefined && now() > until) return null;
    await sleep(1000);
  }
}

/** ZEC from zatoshi (BigInt), exact: at least two decimals, at most eight. */
export function zec(zat) {
  const frac = String(zat % 100_000_000n).padStart(8, "0").replace(/0{1,6}$/, "");
  return `${zat / 100_000_000n}.${frac}`;
}
