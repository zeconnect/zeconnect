// Must not type-check: get() answers a frame or null.
import { Mailbox } from "@zeconnect/web/mailbox";
const m = new Mailbox({ relay: "x", ohttpRelay: "y", keysHash: new Uint8Array(32) });
const n: number = await m.get(new Uint8Array(16));
void n;
