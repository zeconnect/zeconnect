//! zeconnect v1 (docs/CONNECT.md).

pub mod access;
pub mod codec;
pub mod crypto;
pub mod handshake;
pub mod messages;
pub mod offer;
pub mod ohttp;
pub mod payment;
pub mod session;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    Malformed(&'static str),
    Crypto,
    BadKey,
    CommitMismatch,
    Expired,
    TooLarge,
    Amount(&'static str),
    State(&'static str),
    Revoked,
    NotShielded,
    WrongNetwork,
    MultiRecipientUnsupported,
    UnknownRequest,
    WrongDirection,
    /// A payee has an Orchard receiver and the wallet did not declare `nu63` (§6.2 rule 7).
    OrchardNeedsNu63,
    /// A payment label breaks §6.2 rule 8.
    Label(&'static str),
    /// A query to a wallet that did not declare `queries`, or received by one (§6.4).
    QueriesUnsupported,
    /// An answer for a query this session is not waiting on (§6.4).
    UnknownQuery,
    /// More payments in one request than the wallet declared it takes (§6.1 `max_payments`).
    TooManyPayments { max: u16 },
    /// A swap request to a wallet that did not declare `swaps`, or received by one (SWAP §2 rule 1).
    SwapsUnsupported,
    /// A swap request or result field breaks SWAP §2.
    Swap(&'static str),
    /// An access module message breaks ACCESS.md, or is sent without its grant.
    Access(&'static str),
    /// An access message to a wallet that did not declare `access`, or received by one (ACCESS §1).
    AccessUnsupported,
    /// A payment's memo is not text the wallet can show (§6.2 rule 6).
    Memo(&'static str),
    /// A field or message of §6.7 to or from a wallet that did not declare
    /// `lifecycle`.
    LifecycleUnsupported,
}

/// A frame to PUT at a mailbox id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outgoing {
    pub id: [u8; 16],
    pub frame: Vec<u8>,
}

#[cfg(test)]
mod tests;
