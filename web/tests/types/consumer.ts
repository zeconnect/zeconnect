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
  const sent = session.requestPayment([new Payee("u1...", 10_000n, "Order 17")]);
  await mailbox.put(sent.outgoing.id, sent.outgoing.frame);
  const restored = Session.fromBytes(session.toBytes());
  void code; void restored;
}
try { await mailbox.delete(new Uint8Array(16)); } catch (e: unknown) { if (e instanceof MailboxError && e.retry) console.log(e.status, FRAME_LEN); }
