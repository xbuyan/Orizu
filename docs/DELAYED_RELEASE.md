# Delayed release with an owner veto (design draft)

Status: draft. No code yet. The decisions in section 8 are open; each has a
recommended default, marked **Recommended**, so the rest of this document
reads as one coherent proposal. When a decision is made, this file is
updated and the status line changes.

## 1. The problem

Today any k guardians can rebuild the evidence key at any moment.
`orizu-guardian recover` does not check whether the owner is overdue, and
nothing gives the owner a chance to object. If k guardians are colluding or
are coerced together, the evidence is opened while the owner is alive and
well. Choosing guardians who cannot be pressured together is the only
defence (README, "Limits and planned fixes").

Goal: a release that happens only after a waiting period, during which the
owner, or someone the owner named in advance, can stop it, and during which
the owner is told it is happening.

Non-goals: stopping k guardians who are willing to wait out the delay;
protecting an owner who is coerced into vetoing; replacing the choice of
independent guardians.

## 2. What exists today

- `orizu checkin` (owner): a passphrase check-in every 30 days, 7 days of
  grace. The normal passphrase sends a liveness alert to every guardian; the
  duress passphrase looks the same on screen and sends a duress alert.
- `orizu-guardian poll`: reports duress and, since 834ca8d, OVERDUE (no
  liveness for 37 days), remembering the newest check-in it has seen.
- `orizu-guardian recover`: takes exactly k share files and prints the key.
  No checks beyond the shares agreeing with each other.
- The relay stores sealed alerts for 90 days. Posting needs a shared token
  held by the owner; reading needs nothing. The relay cannot read alerts.
- The owner has no inbox: the owner only posts, and never fetches.
- Alerts are not signed. `config.json` holds the post token and the guardians'
  public keys in plain text, and `state.json` holds bcrypt hashes of both
  passphrases.

## 3. The constraint that shapes everything

Shamir recovery is arithmetic. Once k guardians hold their shares, nothing
in any software can stop them combining those shares, with Orizu's tool or
with any other program, at any time. A waiting period enforced only by
`orizu-guardian recover` is a speed bump for people who use that tool, not a
guarantee. Real enforcement needs something the guardians do not control: a
second secret that someone else releases only after the delay.

So there are two honest levels:

- **Level 1, procedural.** Guardians file a signed release request. Everyone
  concerned can see it. The official tool refuses to recover until the delay
  has passed with no valid veto. Bypassable by anyone who writes their own
  combine step, so it protects against hasty or coerced use of the official
  tool and gives the owner a warning, nothing more.
- **Level 2, enforced.** The evidence key is first encrypted under a random
  token R. The guardians' shares rebuild only the encrypted key. R is held by
  one or more relays, and a relay hands R out only after a mature, unvetoed
  request. Early release then needs k guardians and the relay operators (or
  the owner's R backup) to collude.

Level 1 is cheap and ships first. Level 2 needs a trusted party and a place
for the owner's R backup, and its formats should be designed now so that
adding it later does not break Level 1.

## 4. Who can hurt whom

| Scenario | Level 1 | Level 2 |
| --- | --- | --- |
| k guardians collude and use any software | not stopped | stopped unless relays collude too |
| k guardians collude and use the official tool | stopped for the delay, owner warned | stopped for the delay, owner warned |
| k guardians are coerced at once | same as above | same as above |
| Owner is coerced and made to veto | not stopped | not stopped (a duress veto is treated as no veto, see decision 4) |
| One relay operator acts alone | learns that requests exist | cannot release anything without k guardians |
| A thief has the owner's device but not the passphrase | cannot veto or check in once alerts are signed (section 5.1) | same |
| Owner is genuinely gone | release after the delay | release after the delay, if the relays still hold R |
| Owner is travelling or in hospital | veto by alternate, or a hold the owner set beforehand | same |
| Relay is down or seized | requests cannot be shared; guardians fall back to talking to each other | evidence lost unless R is on several relays or backed up |

## 5. Building blocks

### 5.1 Owner identity (prerequisite)

A veto or hold must be provably from the owner, or anyone with the relay's
post token could cancel a legitimate release. That is the same gap as the
unsigned liveness alerts. So the first piece is an owner signing key:

- The key is generated at `orizu init` and the public half is registered with
  every guardian at distribution, confirmed by fingerprint as guardian keys
  already are.
- The private half is stored encrypted under a memory-hard key derived from
  the passphrase. **Recommended:** two wrapped copies of the same key, one per
  passphrase (normal and duress), indistinguishable on disk. Which one opens
  with what you typed decides whether the action is normal or duress. This
  also removes the bcrypt hashes that allow cheap offline guessing today.
- Every owner message (liveness, duress, share, veto, hold) is signed;
  guardians reject unsigned or wrongly signed messages once they have pinned
  the owner key. Until then unsigned alerts are accepted with a warning.

### 5.2 Guardian keys and relay access

Requests come from guardians, so guardians need signing keys (Ed25519,
created by `orizu-guardian keygen`) and a way to post. Today they can only
fetch. The relay needs per-party write access (decision 9).

### 5.3 The owner's inbox

The owner needs to receive release requests: an owner key pair for sealed
messages, registered like a guardian's, and `orizu checkin` and `orizu
status` fetch the owner's inbox. Alternates have inboxes too.

### 5.4 Messages

All messages are signed and sealed to each recipient the way alerts are now,
so the relay learns nothing. Level 2 additionally needs the relay to read
requests and vetoes (they are signed, not sealed, to the relay), which leaks
that a release was requested and when.

- **Request**: set ID, filing guardian ID, the newest liveness time that
  guardian has seen, a reason code (overdue or duress), signed time.
  It is mature once k distinct guardians have filed.
- **Veto**: set ID, which request it answers, signed by the owner or an
  alternate. An owner veto is final for that request. An alternate's veto
  extends the delay by one further period, at most M times (decision 5).
- **Hold**: set ID, "no release before this date", signed by the owner,
  up to 90 days ahead. For travel or surgery, filed before the owner is
  unreachable.
- **Objection** (optional): a guardian says they do not agree. Informational.

### 5.5 State machine

    IDLE -> PENDING -> MATURE -> RELEASED
              |  ^
              v  |
           VETOED / HELD

- IDLE to PENDING: k guardians have filed requests and the filing condition
  holds (decision 2).
- PENDING to MATURE: the delay D has passed since the k-th request, with no
  valid veto and no hold in force.
- Any valid owner veto returns PENDING to IDLE. An alternate's veto restarts
  the clock, up to M times.
- A new owner liveness alert while PENDING does not cancel the request by
  itself in Level 1: a signed liveness alert is evidence, shown to guardians,
  but the veto is the explicit act. (Decision 6 covers whether a liveness
  alert should auto-veto.)
- MATURE: `orizu-guardian recover` is allowed. At Level 2 the relay also
  hands out R.

### 5.6 Timing

The owner checks in every 30 days, so the waiting period must be long enough
for an owner who is late, but not dead, to see the request. If requests are
allowed only once the owner is overdue (day 37), the earliest release is day
37 plus D, and an owner who returns at any point before then sees the
request at their next check-in. With D = 14 that is day 51. If requests are
allowed at any time, D must be at least the owner's polling interval plus a
margin, over 30 days, which makes every legitimate release slow. That is why
decision 2 recommends the overdue-or-duress condition.

## 6. Level 2 in more detail (designed now, built later)

- At `distribute`, the owner generates R and encrypts the evidence private
  key under it. The Shamir shares are shares of that ciphertext, so k
  guardians alone get nothing usable.
- R is split m-of-r across r independent relays (for example 2 of 3) so no
  single operator can withhold it or release it.
- The owner registers a "vault" with each relay: the owner's veto key, the
  alternates' keys, the guardians' signing keys, k, and D, all signed by the
  owner. A relay checks signatures and uses its own clock for the delay.
- The owner keeps a backup of R (printed, or in a safe place). With it the
  owner plus k guardians can recover without any relay. This weakens the
  property "the owner can never open evidence alone" only if the owner also
  has k shares, which an owner holding fewer than k never does.
- Costs: relay operators become semi-trusted for availability and see request
  metadata; a lost R (all relays gone, no backup) destroys the evidence.

## 7. Phased build order

Each phase is its own set of small patches, and none starts before the
previous one's tests pass.

1. **Owner identity.** Signing key wrapped under both passphrases, signed
   alerts, guardians pin the owner key. Fixes the unsigned-alert and bcrypt
   gaps on its own.
2. **Keys and inboxes.** Guardian signing keys, per-party relay write access,
   owner and alternate inboxes.
3. **Request, veto and hold as a pure library** with a fake clock: the state
   machine, every transition, and clock-skew handling, tested before any
   command uses it.
4. **Commands.** `orizu-guardian request`, `status`, gated `recover`; owner
   `veto` and `hold`; `checkin` and `status` showing a pending request.
5. **Level 2** if decision 1 says so: R, vault registration, multi-relay
   split, migration of existing sets through `rotate`.
6. **Release bundle.** Sentinel's sealed files, Aegis records and a manifest
   delivered together, so guardians can prove what they decrypt.

## 8. Decisions

Each is open until marked. **Recommended** is my proposal, not a decision.

1. **Enforcement level.** (a) Level 1 first, with Level 2 formats frozen now
   and built later. **Recommended.** (b) Level 2 from the start. (c) A
   time-lock puzzle instead: it enforces delay without trusting a relay but
   cannot be vetoed, because the owner cannot see a private computation.
   (d) A Bitcoin-timelock design: not worked out here, and worth a separate
   look with Aegis's OpenTimestamps work before the end-to-end demo.
2. **When guardians may file a request.** (a) Only when their own poll shows
   overdue or duress. **Recommended.** (b) At any time, with D over 30 days.
   (c) As (a), and at Level 2 also enforced by the relay's own clock of the
   owner's last post.
3. **Default delay D.** (a) 7 days. (b) 14 days, configurable from 3 to 90.
   **Recommended.** (c) 30 days.
4. **Duress.** (a) Ignore it for release purposes. (b) A duress alert allows
   a request immediately and shortens D to 48 hours, and a veto typed with
   the duress passphrase is shown to guardians as a duress veto and does not
   count. **Recommended.** (c) A duress alert releases without any delay.
5. **Alternates.** (a) None, only the owner can veto. (b) Alternates hold
   veto-only keys; each veto restarts the clock, at most twice, and only the
   owner's veto is final. **Recommended.** (c) Alternates have the owner's
   full veto power.
6. **Liveness while a request is pending.** (a) It does not cancel; the
   owner must veto explicitly. **Recommended.** (b) A valid liveness alert
   cancels the request automatically.
7. **Owner hold.** (a) Include "hold until a date", up to 90 days.
   **Recommended.** (b) Leave it out.
8. **Signature scheme.** (a) Ed25519 from the Go standard library.
   **Recommended.** (b) secp256k1 Schnorr, as in Kinga's owner key.
9. **Who may post to the relay.** (a) A separate token per party, issued by
   the relay operator. (b) One shared token for guardians and one for the
   owner. (c) Posts authenticated by the sender's registered signature rather
   than a token. **Recommended**, because it needs no secret handed out and
   fits section 5.1.
10. **Owner learns of a request.** (a) At `checkin` and `status` only.
    (b) Also an `orizu watch` command that polls on a schedule, for an
    owner who keeps a device on. **Recommended.**

## 9. What this does not solve

- Guardians who are willing to wait, and the owner dead: release follows.
  That is the point.
- k guardians using their own software at Level 1.
- A coerced owner who vetoes under a normal passphrase.
- Clock trouble beyond the 24-hour skew allowance already used for liveness.
- Where the Aegis records come from when evidence is released (phase 6).
