# Threat Model (draft — pre-build)

This file will track deliberate deferrals and trust assumptions as Orizu is
built, following the same practice as Aegis's THREAT_MODEL.md.

## Decided so far

- **Guardian custody over automated custody.** Shares are held by human
  guardians rather than servers or automated systems. Rationale: a fully
  automated release mechanism risks firing at the wrong time, or releasing
  to the wrong or least-relevant party. This trades convenience for requiring
  a human judgment call at the moment of release.
- **Active proof-of-life requirement.** A "checked in" state must be backed
  by active proof that it is genuinely the owner, not a passive device
  heartbeat — a device that is seized but still powered/connected could
  otherwise keep signaling "alive" after compromise. The exact mechanism for
  this proof is not yet designed.
- **Guardian threshold: configurable k-of-n, defaulting to every guardian.**
  The config's `threshold` says how many guardians must act together to
  rebuild the key; with no `threshold` it equals the number of guardians (the
  strict all-must-agree behaviour of earlier versions, for example 3-of-3).
  A higher k resists a single compromised or coerced guardian but means that
  losing n-k+1 shares destroys the evidence permanently. A lower k survives
  lost shares but lets any k colluding or coerced guardians release without
  the owner. `orizu distribute` and `orizu rotate` print both consequences
  before anything is sent. Nothing in Orizu yet delays or lets the owner veto
  a release by k guardians; that is a planned design (a delayed release the
  owner can cancel).

## Open questions (not yet resolved)

- What constitutes "active proof of life" (mechanism TBD)
- Check-in interval and grace period
- How trigger state hands off into Sentinel's escrow

## Accepted gaps (deliberate deferrals)

- **Relay has no sender authentication.** Alerts are anonymously sealed by
  design (no sender identity to check), so the relay cannot distinguish a
  genuine alert from spam aimed at a known guardian public key. A forged
  blob only wastes a guardian's attention on a failed decryption — it
  cannot be read or forged as real content — but this remains an
  unhardened spam/DoS surface.
- **No TLS on the relay.** Needed before any real deployment: even though
  payloads are opaque, plain HTTP still leaks metadata (which guardian ID
  is being posted to or polled, and when) to anyone observing the
  connection.
- **Guardian public-key exchange is trust-on-first-use, not cryptographically
  enforced.** `orizu-guardian keygen` asks the guardian to share their
  public key with the owner "over a channel you already trust," but
  nothing in the code verifies that channel or detects a substituted key.
  An attacker who intercepts the exchange and swaps in their own public
  key could receive that guardian's alerts undetected. This is a process
  discipline, not a guarantee.
- **Duress alert delivery has no retry.** If the relay is unreachable at
  the moment of a duress check-in, the alert is silently lost — errors go
  to stderr only (to preserve the no-visible-difference property on
  stdout), with no queue or retry mechanism.