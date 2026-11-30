# Design and limits

Frict is a self-hosted push second factor for [Authentik](https://goauthentik.io).
The name comes from the Greek *phryktós*, a signal fire.

## Limits

Read these before deploying.

- **Approve-only.** Authentik's Duo stage puts nothing from frict-server on
  the login page, so there is no number to match. NIST SP 800-63B-4 calls
  approval without a transferred secret "no longer considered acceptable"
  (§3.1.3) and requires out-of-band authenticators that ask for approval to
  accept the secret's transfer instead (§3.1.3.1). Frict doesn't meet that,
  and it is open to push bombing. The gap is accepted; the
  [safeguards](#safeguards) limit the damage. Use WebAuthn where phishing
  resistance matters.
- **Android only.** There is no iOS app. Enrollment requires Android key
  attestation chaining to Google's roots.
- **Push from your own server.** The Play build of the app registers with
  its publisher's Firebase project, and frict-server needs that project's
  FCM sender key to wake a phone (`FRICT_FCM_PROJECT_ID`,
  `FRICT_FCM_CREDENTIALS_FILE`). So the Play app gets pushes only from
  servers run by its publisher. On any other server, users open the app to
  approve (it polls while open), or the operator builds and publishes their
  own app with their own Firebase project.
- **Enrollment needs the app's signing digests.** frict-server refuses
  every enrollment until `FRICT_APP_SIGNING_CERTS` lists the SHA-256
  signing-certificate digest(s) of the app build your users install: your
  own build or the Play build. To read them, install that build on a phone
  connected over adb and run (needs `adb` and `apksigner` from the Android
  SDK build-tools):

  ```bash
  ( set -eo pipefail
    pkg=app.frict.android
    dir=$(mktemp -d)
    for p in $(adb shell pm path "$pkg" | sed 's/^package://' | tr -d '\r'); do
      adb pull "$p" "$dir/" >/dev/null
    done
    apksigner verify --print-certs "$dir/base.apk" | sed -n 's/.*SHA-256 digest: //p' | paste -sd,
  )
  ```

  Expect adb's "1 file pulled" line, then one line of comma-separated hex
  ready for `FRICT_APP_SIGNING_CERTS`. Case and colons don't matter, so Play
  Console's colon form works too.

- **Free software, no support.** Frict is licensed under the GNU GPL v3.
  Nobody supports third-party deployments.

## Architecture

```
browser / LDAP bind ──► Authentik ──Duo Auth API──► frict-server ──FCM──► phone
                                                        ▲                  │
                                                        └── device API ────┘
```

- **frict-server** (Go, SQLite) serves Duo's Auth API to Authentik and the
  device API to the app. It speaks plain HTTP; TLS terminates in a reverse
  proxy in front of it.
- **frict-android** holds the keys and asks the user.
- **Authentik is unchanged.** Its Duo stages take a free-text API hostname,
  which points at frict-server instead of Duo.

### How it plugs into Authentik

Authentik's Duo stages call three endpoints, each HMAC-signed (Duo sig v5)
with the stage's client secret, which frict-server verifies:

| Endpoint | Called by | Frict does |
|---|---|---|
| `POST /auth/v2/enroll` | Duo setup stage | Creates a user and a single-use activation code; returns the app link and its QR code |
| `POST /auth/v2/enroll_status` | Duo setup stage | Reports whether a phone used the code |
| `POST /auth/v2/auth` | Validation stage | Pushes and blocks until the phone answers or the challenge expires |

The Duo Admin API is not implemented; leave the stage's admin keys blank.
`async=1` is refused. Authentik's LDAP outpost runs a validation stage in
its bind flow, so Linux logins through SSSD wait for the same push
([ldap.md](ldap.md)).

### Device protocol

The app holds two non-exportable P-256 keys in StrongBox or the TEE: a
`device_key` with no user auth for background requests, and an
`approval_key` that needs the fingerprint or screen lock on every use and
signs only answers. Both keys' attestation chains are checked at
enrollment. Details: [device-protocol.md](device-protocol.md).

### Enrollment

1. Authentik's Duo setup stage shows the QR code frict-server generated.
2. The app scans it, creates both keys and sends their public keys,
   attestation chains and its Firebase Installation ID (FID).
3. frict-server checks each chain (Google root, revocation list, key
   properties, app package and signing digest) before spending the code.
4. `enroll_status` reports success.

### Login

1. Authentik calls `/auth`, which blocks.
2. frict-server creates a challenge: random 128-bit ID, single use,
   expiring after `FRICT_CHALLENGE_TTL` (60–120 s).
3. FCM carries only the challenge ID and the user ID, both random. Google
   never sees who signs in to what.
4. The app fetches the details with a `device_key` signature and shows
   username, IP address, site and time.
5. The user approves, or denies with "I didn't start this" or "cancel". The
   `approval_key` signs the answer.
6. frict-server answers Authentik in Duo's vocabulary: `allow`, `fraud`
   (I didn't start this), `deny` (cancel) or `timeout`.

Without a push, the app finds pending challenges by polling.

### Removal

"Remove this phone" deletes the user, its device and its login records on
frict-server. frict-server never tells Authentik. Authentik's next `/auth`
for that user gets Duo's unknown-user answer, HTTP 400 code 40002, which
Authentik logs as `configuration_error`.

## Safeguards

frict-server answers the Duo API accurately and protects the phone. What to
do with an answer (alerts, who needs MFA, flows) is the Authentik admin's
job.

| Setting | Default | Does | Why |
|---|---|---|---|
| `FRICT_PUSH_CAP` | 10 | Pushes since the last approved login before the cooldown applies | A person rarely needs more than a few tries; 10 leaves room for missed pushes |
| `FRICT_PUSH_COOLDOWN` | 15 min | Once over the cap, the least time between pushes | Holds a push bomber to 4 an hour; lifts by itself |
| `FRICT_NOT_ME_COUNT` | 2 | "I didn't start this" answers that pause the user's pushes… | One mistaken tap costs nothing |
| `FRICT_NOT_ME_WINDOW` | 60 min | …when given within this long | Two reports in an hour are an attack, not a slip |
| `FRICT_PAUSE` | 30 min | How long the pause lasts | Long enough for the admin to act on the alert; short enough not to lock the user out for the day |

- "I didn't start this" means the password is compromised: the push only
  happens after the password step.
- An approval resets the push count, not the "I didn't start this" count.
- A refused push answers `deny` with Duo's `locked_out` status, and
  `status_msg` names the safeguard. No push is sent and none is counted.
- frict-server never disables a device. To stop one, an Authentik admin
  deletes the user's Duo device.
- Alerting is Authentik's: its `login_failed` event records the Duo status,
  so a notification rule can alert on `fraud`.

## Retention

- A login record (IP address, username, site Authentik sent) is deleted
  once it expired more than max(24 h, `FRICT_NOT_ME_WINDOW`) ago, so every
  answer the pause counts is still there.
- A user whose activation code expired unused is deleted 24 h after the
  expiry.
- Both run at startup and hourly. Removal deletes at once.

## Security log

Every rejected request is one `WARN` line with message `security`, naming
the event, endpoint, reason and client IP. Signatures, keys, secrets,
activation codes and FIDs are never logged. The client IP is the TCP peer
or, when the peer is in `FRICT_TRUSTED_PROXIES` (default loopback), the
last `X-Forwarded-For` hop that isn't.

## TLS

Authentik's `duo_client` trusts only its own bundle of CA roots, and Let's
Encrypt's root isn't in it. frict-server's certificate therefore either
chains to a root in that bundle, or the system CA bundle is mounted over
`duo_client`'s `ca_certs.pem` in the Authentik server and worker.
`scripts/duo-tls-check.sh` runs `duo_client` inside a container to prove
the chain is accepted; CI runs it against the e2e stack. The mount path
contains the image's Python version, so rerun the check on every Authentik
upgrade.

## Timing limits

| Limit | Value | Consequence |
|---|---|---|
| Authentik's `/auth` wait | ~213 s, then HTTP 408 (measured) | `FRICT_CHALLENGE_TTL` is capped at 120 s |
| SSSD PAM login | ~90 s | `FRICT_CHALLENGE_TTL` ≤ 85 s for LDAP logins; SSSD needs `ldap_opt_timeout = 90` (`TestSSSDTunedSurvivesPush`) |

## Settled decisions

| Decision | Why |
|---|---|
| Speak Duo's Auth API, not a forked Authentik stage | Authentik stays stock and upgradable |
| Approve-only, no number matching | Impossible through the Duo stage; the gap is stated above |
| A pause blocks (`locked_out`), it doesn't mute | Authentik resubmits after every failure, so a mute leaves the attacker's challenge pending beside the user's |
| Frict stays thin; Authentik alerts | One place for policy and notifications |
| FCM carries random IDs only | The push provider learns nothing about the login |
| Custom device signature, not RFC 9421 or WebAuthn | Neither platform ships the parsers; see [device-protocol.md](device-protocol.md) |
| Strict attestation by default | A software key or a repackaged app can't enroll |
| SQLite (`modernc.org/sqlite`), Go standard library plus `golang.org/x/oauth2` and `github.com/boombuler/barcode` (QR) | One file to back up; few dependencies |
