# Threat Model

Deliberate decisions, mitigations and accepted gaps, following the same
practice as Aegis's THREAT_MODEL.md. The README's "Limits and planned fixes"
table pairs each gap with its fix; this file keeps the reasoning.

## Decided

- **Guardian custody over automated custody.** Shares are held by human
  guardians rather than servers or automated systems. Rationale: a fully
  automated release mechanism risks firing at the wrong time, or releasing
  to the wrong or least-relevant party. This trades convenience for requiring
  a human judgment call at the moment of release.
- **Active proof of life.** A "checked in" state is backed by the owner typing
  a passphrase, not by a passive device heartbeat: a device that is seized
  but still powered could otherwise keep signalling "alive". The owner also
  sets a duress passphrase that looks identical on screen but alerts guardians.
  The interval is 30 days with a 7-day grace period. Passphrase only, with no
  second factor, was chosen for use under stress or poor connectivity.
- **Guardian threshold: configurable k-of-n, defaulting to every guardian.**
  The config's `threshold` says how many guardians must act together to
  rebuild the key; with no `threshold` it equals the number of guardians (the
  strict all-must-agree behaviour of earlier versions, for example 3-of-3).
  A higher k resists a single compromised or coerced guardian but means that
  losing n-k+1 shares destroys the evidence permanently. A lower k survives
  lost shares but lets any k colluding or coerced guardians release without
  the owner. `orizu distribute` and `orizu rotate` print both consequences
  before anything is sent. A release by k guardians through Orizu's tool waits
  out a delay the owner can veto or hold; other software is not delayed.

## Mitigated since the first draft

- **Relay spam.** Posting needs a shared token and every request is
  rate-limited per IP. Reading stays unauthenticated on purpose, so guardians
  need no secret; the cost is the metadata leak listed below.
- **TLS.** The relay serves HTTPS with automatic Let's Encrypt certificates
  or a supplied certificate, and refuses to start without TLS unless
  `-insecure-http` is passed explicitly.
- **Substituted guardian keys.** Public-key exchange is still trust on first
  use, but `distribute` and `rotate` print every guardian's fingerprint and
  refuse to continue unless the owner types `yes`.
- **Guardians forgetting the owner's last check-in.** The relay used to keep
  alerts for 30 days while the overdue deadline is 37, so a long-silent owner
  could never show as OVERDUE. The relay now keeps alerts for 90 days (a test
  pins that this stays longer than interval plus grace), and
  `orizu-guardian poll` remembers the newest check-in it has seen. A liveness
  alert dated more than 24 hours ahead of the guardian's clock is ignored, so
  a forged one cannot be remembered.
- **Lost notifications.** Failed alerts go into a retry queue (kept up to 37
  days) and are resent on the next check-in or `orizu retry`.

## Open gaps (details and planned fixes are in the README)

- **Early release by k guardians.** The delay, veto and hold are checked by
  `orizu-guardian recover` only. k guardians with other software, or with a
  set that has no sign keys, are not delayed.
- **Level 2 trusts relay operators.** Any threshold of them can release the
  token early, which helps only someone who also has k guardian shares. If too
  many are lost and there is no printed token, the evidence is gone. A relay
  stores its token share unencrypted, and learns who is in a vault, when
  requests and vetoes arrive, and whether a veto was under duress.
- **The printed token skips the relays.** Whoever has it and k shares is not
  delayed.
- **A coercer can see that guardians filed.** `checkin` and `status` list
  requests, without the reason. A request filed while the owner is on time
  suggests a duress signal.
- **A veto needs delivery.** A guardian who has not polled since it was sent
  does not have it. `recover` polls first, and judges by what it saw before if
  the relay cannot be reached.
- **Overdue detection depends on polling.** A guardian who first polls more
  than 90 days after the owner's last check-in sees "no liveness signal
  received yet", not OVERDUE, because the relay has forgotten it.
- **Share expiry.** A share the guardian has not fetched vanishes from the
  relay after 90 days, and the owner gets no acknowledgement that guardians
  received theirs.
- **Alerts before pinning.** The owner signs every alert, but a guardian who has
  not yet received a signed share has no key to check against and accepts
  unsigned alerts, so someone with the POST token and guardian public keys can
  still forge them. The first signed share is trusted on first use.
- **Offline passphrase guessing.** `state.json` holds the signing key wrapped
  under Argon2id; a weak passphrase can be guessed by someone who copies it, who
  can then also sign as the owner.
- **What signed posting reveals.** A relay run with `-senders` learns which
  registered key posted each alert. With only the shared token it does not.
  A captured signed request can be replayed to a different relay, or to the
  same one after a restart, for up to 5 minutes; this can only add duplicates.
- **Unencrypted guardian files.** `key.json` and `share.json` are plain JSON
  (mode 0600, which Windows does not enforce).
- **Relay metadata and limits.** Anyone who knows a guardian ID can see that
  alerts exist and when. The per-IP rate limit slows a check-in to a very
  large guardian set; the owner's client waits for the relay's Retry-After
  and retries, and the operator can raise the limit. Expired records are
  deleted hourly. One relay is a single point of failure, and its outage
  looks like owner silence.
- **Rotation.** Old shares cannot be revoked and old evidence is not migrated.
