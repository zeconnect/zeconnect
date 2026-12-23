// Written from web/README.md alone: must type-check against the packed package.
import init, { AppPairing, Payee, Session } from "@zeconnect/web";
import { Mailbox, MailboxError, FRAME_LEN } from "@zeconnect/web/mailbox";

await init();
const keysHash: Uint8Array = new Uint8Array(32);
const mailbox = new Mailbox({ relay: "https://mailbox.example", ohttpRelay: "https://relay.example/", keysHash });
const pairing = new AppPairing(mailbox.route.relay, mailbox.route.ohttpRelay, keysHash, "Example Shop", 50_000_000n, 0n, 300n);
const m0 = pairing.msg0();
await mailbox.put(m0.id, m0.frame);
const frame: Uint8Array | null = await mailbox.get(pairing.msg1Id());
if (frame) {
  const paired = pairing.onMsg1(pairing.msg1Id(), frame, 0n);
  const code: string = paired.confirmationCode;
  const session: Session = pairing.takeSession();
  const wait: boolean = paired.lifecycle && session.lifecycle() && !session.walletConfirmed();
  const sent = session.requestPayment([new Payee("u1...", 10_000n, "Order 17")], session.lifecycle() ? 900n : undefined);
  await mailbox.put(sent.outgoing.id, sent.outgoing.frame);
  session.requestPayment([new Payee("u1...", 10_000n)]);
  const back = session.withdrawRequest(sent.id);
  await mailbox.put(back.id, back.frame);
  const ids: Uint8Array[] = [...session.pollLists(1n).previous, ...session.pollLists(1n).current, ...session.pollLists(1n).stored];
  session.acceptRevoke();
  const over: boolean = session.isRevoked();
  void over; void wait; void ids;
  const restored = Session.fromBytes(session.toBytes());
  void code; void restored;
}
try { await mailbox.delete(new Uint8Array(16)); } catch (e: unknown) { if (e instanceof MailboxError && e.retry) console.log(e.status, FRAME_LEN); }

// Access modules (README "Access modules"), on a view-only pairing.
const view = new AppPairing(mailbox.route.relay, mailbox.route.ohttpRelay, keysHash, "Example Explorer", 0n, 0n, 300n);
const vframe: Uint8Array | null = await mailbox.get(view.msg1Id());
if (vframe) {
  const paired = view.onMsg1(view.msg1Id(), vframe, 0n);
  const takes: boolean = paired.access && paired.viewOnly;
  const s: Session = view.takeSession();
  const off: boolean = s.viewOnly();
  const asked = s.requestAccess(1 | 2 | 4);
  await mailbox.put(asked.outgoing.id, asked.outgoing.frame);
  const held: number = s.grantedModules() & s.supportedModules();
  const q = held & 1 ? s.queryAddress() : s.queryHistory(0n);
  const sign = s.requestSignIn("https://explorer.example", new Uint8Array(32), 0n, 600n, new Uint16Array([2, 1]));
  const ev = s.receive(q.outgoing.id, q.outgoing.frame);
  const address: string | undefined = ev.address;
  const entries = ev.entries ?? [];
  for (const e of entries) { const t: Uint8Array = e.txid; const st: string = e.state; const z: bigint = e.inZat + e.outZat; void t; void st; void z; }
  const pk: Uint8Array | undefined = ev.publicKey;
  const g: number | undefined = ev.modules;
  const since: bigint | undefined = ev.since;
  void takes; void off; void sign; void address; void pk; void g; void since;
}
