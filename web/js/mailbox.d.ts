// Types for mailbox.js.

/** Every frame on the wire is this many bytes (CONNECT §3). */
export const FRAME_LEN: 4096;
/** The one length of an encapsulated answer (§3.1). */
export const ENC_RESPONSE_LEN: 4208;
/** Largest gateway key configuration read. */
export const MAX_KEYS_LEN: 8192;
/** The gateway's well-known path on the directory (§3.1). */
export const GATEWAY_PATH: "/.well-known/ohttp-gateway";

export class MailboxError extends Error {
  constructor(status: number, what: string, retry?: boolean);
  /** The mailbox's HTTP status, or 0 when no mailbox answer arrived. */
  readonly status: number;
  /** True when no answer arrived and the same call may be made again. */
  readonly retry: boolean;
}

/** A mailbox route: the directory, its Oblivious HTTP relay, and the 32-byte hash of the gateway's key configuration. */
export interface Route {
  relay: string;
  ohttpRelay: string;
  keysHash: Uint8Array;
}

/** Mailbox operations for one route. */
export class Mailbox {
  /** `options.ohttpRelay`: this client's own relay, used in place of the route's. */
  constructor(route: Route, options?: { ohttpRelay?: string });
  readonly route: Route;
  /** Stores a 4096-byte frame at a 16-byte id. */
  put(id: Uint8Array, frame: Uint8Array): Promise<void>;
  /** The frame at `id`, or null when there is none. */
  get(id: Uint8Array): Promise<Uint8Array | null>;
  /** Removes the frame at `id`. */
  delete(id: Uint8Array): Promise<void>;
}
