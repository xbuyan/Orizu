# Orizu

A dead man's switch for evidence and secrets, built on Shamir's Secret Sharing.

Orizu holds no automated trust: the key that opens your evidence is split
among human guardians, and it is rebuilt only when enough of them choose to
act together. A guardian is alerted by silence, not by a device heartbeat:
the owner proves they are still in control by typing a passphrase.

Orizu is the third project in a sequential security roadmap:
Kinga → [Aegis](https://github.com/xbuyan/aegis) → Orizu →
[Sentinel](https://github.com/xbuyan/sentinel). Aegis timestamps evidence,
Orizu decides who may release the key, and Sentinel encrypts and decrypts
the evidence itself. Orizu uses
[sharekit](https://github.com/xbuyan/sharekit) for its Shamir math.

## Status

Experimental and not independently audited. The core flow works and is
covered by tests, but several gaps below matter for real use, and silence
detection only works for a guardian who polls at least once within 90 days
of the owner's last check-in. Read "Limits and planned fixes" before
trusting Orizu with anything.

## What is built

| Piece | What it does |
| --- | --- |
| `orizu` | The owner's tool: `init`, `upgrade`, `checkin`, `status`, `distribute`, `retry`, `rotate`, `appoint`, `senders`, `veto`, `hold`, `watch`. |
| `orizu-guardian` | The guardian's tool: `keygen`, `signkey`, `poll`, `request`, `veto`, `status`, `recover`. |
| `orizu-relay` | A small HTTP relay that stores sealed alerts for guardians to fetch. It cannot read them. |

How it works:

1. The owner lists guardians and a threshold k in `~/.orizu/config.json`
   (2 to 255 guardians; k from 2 up to the number of guardians).
2. `orizu distribute` generates a NaCl keypair, splits the private key into
   one Shamir share per guardian (any k rebuild it), seals each share to that
   guardian's public key, and posts it through the relay. The private key is
   never written to disk on the owner's machine. The public key is saved to
   `~/.orizu/evidence-pubkey.json` and is used to encrypt evidence.
3. Each successful `orizu checkin` sends every guardian a sealed liveness
   alert. Typing the separate duress passphrase looks identical on screen
   but sends a duress alert instead.
4. `orizu-guardian poll` fetches and opens a guardian's alerts, saves the
   share to `~/.orizu-guardian/share.json`, and reports duress and overdue
   status. It remembers the newest check-in it has seen in
   `~/.orizu-guardian/liveness.json`, because the relay forgets alerts after
   90 days. It is observation only; nothing is released automatically.
5. When k guardians decide to release, they bring their `share.json` files
   together and run `orizu-guardian recover`. It checks that the shares agree
   and that the rebuilt key matches the fingerprint, then prints the key
   (and nothing else) to stdout so it can be piped into Sentinel.

Before any share is sent, `orizu distribute` and `orizu rotate` print what
the chosen k-of-n means: how many guardians can release without you, and how
many lost shares destroy the evidence forever. They also require you to type
`yes` after confirming each guardian's public-key fingerprint over a separate
channel.

## Quick start

Requires Go 1.26.4 or newer.

```
go build ./cmd/orizu ./cmd/orizu-guardian ./cmd/orizu-relay
```

1. **Relay** (any machine the owner and guardians can reach). Real use needs
   TLS and a shared POST token:
   `orizu-relay -autocert-domain relay.example.org -post-token-file token.txt`.
   For local testing only: `orizu-relay -insecure-http -post-token test`.
   A relay built before this change keeps alerts for only 30 days; rebuild and
   restart yours. An owner with many guardians can raise the limit with
   `-rate-burst` and `-rate-per-minute`.
2. **Each guardian**: run `orizu-guardian keygen`. Give the owner the guardian
   ID, public key and fingerprint.
3. **Owner**: write `~/.orizu/config.json`:

   ```json
   {
     "relay_url": "https://relay.example.org",
     "post_token": "same token the relay was started with",
     "threshold": 2,
     "guardians": [
       { "id": "alice", "pub_key": "<base64 from keygen>" },
       { "id": "bram",  "pub_key": "<base64 from keygen>" },
       { "id": "chidi", "pub_key": "<base64 from keygen>" }
     ]
   }
   ```

   Leave out `threshold` and it equals the number of guardians (every guardian
   must cooperate), which is how every earlier Orizu version behaved.
4. **Owner**: `orizu init` (sets the normal and duress passphrases and prints your
   owner fingerprint; give it to your guardians), then
   `orizu distribute`.
5. **Each guardian**: run `orizu-guardian poll` soon after distribution (the
   relay forgets alerts after 90 days, including a share that was never
   fetched) and keep running it at least monthly.
6. **Owner**: `orizu checkin` at least every 30 days (a 7-day grace period
   follows). `orizu status` shows the deadline; `orizu retry` resends
   notifications that failed to reach the relay.
7. **Encrypting evidence** is Sentinel's job:
   `sentinel encrypt <evidence> ~/.orizu/evidence-pubkey.json <sealed>`.

### Releasing evidence

Exactly k guardians bring their `share.json` files together (in person, on a
call, any channel they trust) and run, on one machine:

```
orizu-guardian recover a.json b.json | sentinel decrypt sealed - evidence.out
```

`recover` needs exactly k files, no more. The key goes through the pipe and
never appears in a command line. To open evidence with the plain `age` tool
instead of Sentinel:

```
orizu-guardian recover a.json b.json | sentinel age-identity - > key.txt
age -d -i key.txt -o evidence.out sealed
```

That writes the key to `key.txt`, so delete it afterwards.

### Compatibility

Shares written by earlier Orizu versions (no `threshold` field) are treated
as 3-of-3 and still recover; a test pins payloads written by the old code.
Rotation does not migrate existing evidence: anything encrypted under the old
public key stays openable only with the old key (see Limits).

Signed posting is optional for now. Each guardian's `sign_key` (printed by
`keygen`, or by `signkey` for an existing guardian) goes in their entry in
`config.json`; `orizu senders > senders.json` then writes the list to give the
relay with `-senders`. The shared token keeps working alongside it, so a sender
is only truly revocable once the token is retired.

Alternates are optional: list them under `"alternates"` in `config.json`, set
up like guardians. They hold no share. `orizu appoint` sends your public keys
to everyone, and check-ins reach alternates too.

### Delayed release

It applies once guardians have sign keys, you have run `orizu appoint`, and
the relay runs with `-senders`.

- A guardian who sees you overdue or under duress runs
  `orizu-guardian request`. Once k have asked, the wait starts (`delay_days`,
  default 14; 48 hours under duress). `recover` refuses until it is over.
- `orizu checkin` shows requests. `orizu status` shows what the last look
  found. `orizu watch 30m` keeps looking while it runs.
- `orizu veto` stops every request filed so far. `orizu hold 21` allows no
  release for 21 days (up to 90; `orizu hold 0` lifts it). Each counts as a
  check-in. With the duress passphrase they look the same, do not count, and
  warn your guardians.
- An alternate runs `orizu-guardian veto` to restart the wait, at most twice.

A veto only reaches a guardian who polls; `recover` polls first. The check is
made by this tool only: k people with their shares and other software are not
delayed.

### Level 2: relays that hold back the key

Level 1 binds only this tool. At Level 2 the guardians' shares rebuild a
locked key, and the token that unlocks it is split among relays that release
it only after the delay, by their own clocks.

1. Run two or three relays, ideally with different operators, each with TLS
   and `-senders` listing you (`orizu senders > senders.json`).
2. Give every guardian a `sign_key`, and add to `config.json`:

   ```json
   "vault_relays": ["https://one.example", "https://two.example", "https://three.example"],
   "vault_threshold": 2
   ```

3. Run `orizu distribute`, or `orizu rotate` for an existing set. **Print the
   token backup it shows.** Without it and without your relays, the evidence
   can never be opened.

After that, `request`, `veto` and `hold` also go to the relays, and `checkin`,
`status` and `watch` ask them. `recover` collects the token from them by
itself, or takes the printed one with `recover --backup`. A relay cannot see
your check-ins, so it applies the full delay even under duress, and does not
check that you are overdue: veto anything you did not expect.

Rotating does not remove an old vault or old shares. Vetoes still go to the
old vaults.

## Limits and planned fixes

Every gap known today, paired with what is planned. "Planned" means decided;
"Proposed" means a fix is outlined here but not yet decided or built. Items
marked "from code reading" were found by reading the source and have not yet
been reproduced with a test.

| Gap | Why it matters | Fix |
| --- | --- | --- |
| The delay and veto are procedural: they bind this tool, not the shares. | k colluding or coerced guardians using other software can still release at any moment. Choosing guardians who cannot be pressured together is the defence. | **Built:** the delayed release above, and Level 2, where relays hold back a token. See [docs/DELAYED_RELEASE.md](docs/DELAYED_RELEASE.md). |
| Silence detection depends on guardians polling. The relay keeps alerts for 90 days, longer than the 37-day overdue deadline, and `poll` remembers the newest check-in it has seen. | A guardian who first polls more than 90 days after the owner's last check-in sees "no liveness signal received yet", never OVERDUE, because the relay has already forgotten the check-in. A liveness alert dated more than 24 hours in the future is ignored, so a forged one cannot hold OVERDUE off. | Fixed for any guardian who polls at least once within 90 days of a check-in. **Proposed** for the rest: poll on a schedule, and ask the owner or the other guardians when a guardian has been away. |
| A share the guardian has not fetched within 90 days is gone from the relay. | A guardian who polls that late never receives their share. `distribute` refuses to run twice, so the owner would have to run `rotate`. | **Proposed:** guardians poll right after distribution, and send an acknowledgement so the owner learns each share arrived. `orizu status` does not show this today. |
| Alerts are signed, but a guardian authenticates them only after pinning the owner key. | A guardian who has not polled a share or appointment accepts unsigned alerts, with a warning. The first one is trusted, so each person should check the printed fingerprint with the owner. | **Available:** `orizu appoint` sends the keys without rotating the evidence key. |
| Check-in is passphrase only. `state.json` holds the signing key wrapped under each passphrase (Argon2id). | Someone with the file can still guess passphrases offline, though each guess is slow, and a captured passphrase is enough to check in. | **Proposed:** an optional second factor. Until then, use long passphrases. |
| Guardian files are not encrypted at rest. | `key.json` (the guardian's private key) and `share.json` are plain JSON. Files are written with mode 0600, but Windows does not enforce those bits, so protection there depends on your profile permissions and disk encryption. | **Proposed:** encrypt both files under a guardian passphrase. |
| Relay limits. A single relay instance. Reads need no token, so anyone who knows a guardian ID can see that alerts exist and when (not what they say). The per-IP rate limit (by default a burst of 20, then about 20 requests a minute) is shared by everything arriving from one address, so a check-in with more guardians than the burst is slowed: the owner's client now waits as the relay asks and retries, which makes 255 guardians take some minutes instead of failing. | Silence cannot be told apart from a relay outage, and metadata leaks. Large guardian sets are slow to notify. | Expired records are now deleted hourly, and `-rate-per-minute` and `-rate-burst` tune the limit. **Proposed:** support more than one relay. |
| Guardian key exchange is trust on first use. | A swapped public key would send a guardian's share to an attacker. The fingerprint gate forces you to look at each fingerprint, but cannot make you compare it over a second channel. | No code fix exists. The gate is the mitigation; the comparison is on you. |
| Rotation cannot revoke old shares or migrate old evidence. | Old guardians can still combine old shares, and evidence under the old key stays openable only with it. Asking old guardians to delete their share is trust, not enforcement. | Migration is manual (recover the old key, `sentinel decrypt`, `sentinel encrypt` to the new public key). **Proposed:** a documented, tested migration procedure. |

See [THREAT_MODEL.md](THREAT_MODEL.md) for the reasoning behind each choice.

## Development

```
go vet ./...
go test ./...
```

## Security

See [SECURITY.md](SECURITY.md) for how to report a vulnerability.

## License

MIT
