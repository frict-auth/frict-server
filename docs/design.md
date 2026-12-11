# Design and limits

Frict is a self-hosted push second factor for [Authentik](https://goauthentik.io).
The name comes from the Greek *phryktós*, a signal fire.

## Limits

Read these before deploying.

- **Approve-only.** Authentik's Duo stage puts nothing from frict-server on
  the login page, so there is no number to match: `/auth` is synchronous,
  and Authentik uses its answer only to allow or deny (inferred from
  Authentik 2026.8.5's `authenticator_validate` source). NIST SP 800-63B-4
  calls approval without a transferred secret "no longer considered acceptable"
  (§3.1.3) and requires out-of-band authenticators that ask for approval to
  accept the secret's transfer instead (§3.1.3.1). Frict doesn't meet that,
  and it is open to push bombing. The gap is accepted; the
  [safeguards](#safeguards) limit the damage. Use WebAuthn where phishing
  resistance matters.
- **iOS attestation is weaker than Android's.** On Android, each key's
  attestation shows it is in the phone's secure hardware, made for this
  enrollment by the Frict app, with the user check the protocol needs. On
  iOS, Apple's App Attest vouches only for its own key and the app: a
  genuine build of an allowed App ID, on genuine Apple hardware. That key
  signs both public keys and the user ID at enrollment, so frict-server
  knows that app sent them, but nothing shows the keys are in the Secure
  Enclave or that the `approval_key` asks for Face ID, Touch ID or the
  passcode: that rests on the app. frict-server neither verifies App
  Attest's fraud receipt nor checks that an App Attest key is used for one
  user only.
- **iPhones get a visible alert.** FCM delivers to iOS through APNs, and
  only a notification iOS shows arrives reliably, so each push to an iPhone
  carries the fixed alert "Sign-in request / Tap to approve or deny"
  ([device-protocol.md](device-protocol.md#push)). It shows even when the
  push is for an account removed only from the phone.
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
- **iPhone enrollment needs the app's App ID.** frict-server refuses every
  iOS enrollment until `FRICT_IOS_APP_IDS` lists the App ID of the iOS
  build your users install: its team ID, a period and its bundle ID, as the
  Identifiers list of the Apple Developer account that publishes it shows.
  Only production App Attest keys of TestFlight and App Store builds enroll;
  `FRICT_APP_ATTEST_ENV=development` also accepts development keys and
  development-signed builds, and `deploy/compose.yaml` pins `production`.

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
- **frict-android** and **frict-ios** hold the keys and ask the user.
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

These are the only Duo endpoints: any other Auth API call (`preauth`, `ping`,
`check`, `auth_status`) gets a 404, and factors other than `push` or `auto` are refused.
The Duo Admin API is not implemented; leave the stage's admin keys blank.
`async=1` is refused. Authentik's LDAP outpost runs a validation stage in
its bind flow, so Linux logins through SSSD wait for the same push
([ldap.md](ldap.md)).

### Device protocol

The app holds two non-exportable P-256 keys in secure hardware (StrongBox
or the TEE on Android, the Secure Enclave on iOS): a `device_key` with no
user auth for background requests, and an `approval_key` that needs the
user on every use and signs only answers. At enrollment, an Android
phone's two key attestations are checked; an iPhone's App Attest
attestation and assertion are. Details:
[device-protocol.md](device-protocol.md).

### Enrollment

1. Authentik's Duo setup stage shows the QR code frict-server generated.
2. The app scans it, creates both keys and sends their public keys, its
   Firebase Installation ID (FID), and either both keys' attestation
   chains (Android) or an App Attest key's attestation and its assertion
   over the enrollment (iOS).
3. Before spending the code, frict-server checks each Android chain
   (Google root, revocation list, key properties, app package and signing
   digest), or the App Attest objects (Apple root, App ID, environment,
   distribution channel, and the assertion's signature over both keys and
   the user ID).
4. `enroll_status` reports success. The device is stored with its
   platform, which picks its minimum app version.

### Login

1. Authentik calls `/auth`, which blocks.
2. frict-server creates a challenge: random 128-bit ID, single use,
   expiring after `FRICT_CHALLENGE_TTL` (60–120 s).
3. FCM carries only the challenge ID and the user ID, both random, and for
   iPhones a fixed alert text. Google and Apple never see who signs in to
   what.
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
  Nothing lifts a pause early.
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
last `X-Forwarded-For` hop that isn't, or `X-Real-IP` when there is no
`X-Forwarded-For`.

| `event` | `reason` |
|---|---|
| `duo_signature_rejected` | `missing_credentials`, `malformed_header`, `unknown_client_id`, `missing_date`, `malformed_date`, `stale_date`, `repeated_x_duo_header`, `bad_signature` |
| `duo_request_rejected` | `unreadable_body`, `bad_params`, `unknown_user` (also a malformed or removed user ID) |
| `device_signature_rejected` | `missing_credentials`, `malformed_header`, `malformed_user_id`, `stale_timestamp`, `bad_signature`, `wrong_endpoint` (valid for another device endpoint: a replay), `unknown_device`, `internal_error` |
| `device_request_rejected` | `unreadable_body`, `bad_request`, `bad_enroll_body`, `activation_invalid`, `activation_used` (a replayed enrollment), `user_mismatch`, `challenge_not_found`, `challenge_not_pending` (a replayed answer) |
| `attestation_rejected` | Android: `malformed`, `chain_signature`, `untrusted_root`, `outside_validity`, `revoked`, `key_mismatch`, `challenge_mismatch`, `security_level`, `key_properties`, `user_auth`, `package`, `signing_cert` (also when `FRICT_APP_SIGNING_CERTS` is empty); field `key` names `device_key` or `approval_key`. iOS: `malformed`, `untrusted_chain`, `nonce_mismatch`, `key_id_mismatch`, `app_id` (also when `FRICT_IOS_APP_IDS` is empty), `counter`, `environment`, `credential_id`, `validation_category`, `assertion_signature`, `bundle_version`; field `key` is `app_attest` |

`user_id` is logged only when the request names one of the form Frict
issues, unverified. `locked_out` answers are not security events.

## TLS

Authentik's `duo_client` trusts only its own bundle of CA roots:
Authentik passes it no CA option. Let's Encrypt's root isn't in the bundle,
and neither are Google Trust Services' (a GTS chain ending at GTS Root R1
fails with `CERTIFICATE_VERIFY_FAILED`, and GTS, not the client, picks the
intermediate). frict-server's certificate therefore either chains to a root
in that bundle, or the system CA bundle is mounted over `duo_client`'s
`ca_certs.pem` in the Authentik server and worker
([install.md](install.md#5-ca-bundle-in-authentik-authentik-host)).
`scripts/duo-tls-check.sh` runs `duo_client` inside a container to prove
the chain is accepted; `e2e/run.sh` runs it in the e2e stack's server and
worker before the tests, so CI fails if the mount stops landing on the
bundle. The mount path contains the image's Python version, so rerun the
check on every Authentik upgrade.

- **Without the mount:** an AWS ACM certificate from its ACME endpoint
  chains to Amazon Root CA 1–4 or Starfield Services G2, all in the
  bundle (untested end to end).
- **Upstream:** `duo_client` 5.7.0 has `disable_ca_pinning`, which uses the
  system trust store with verification on; Authentik's Duo stage has no
  setting for it (untested).

## Timing limits

| Limit | Value | Consequence |
|---|---|---|
| Authentik's `/auth` wait | ~213 s, then HTTP 408 (measured) | `FRICT_CHALLENGE_TTL` is capped at 120 s |
| SSSD PAM login | ~90 s | `FRICT_CHALLENGE_TTL` ≤ 85 s for LDAP logins; SSSD needs `ldap_opt_timeout = 90` (`TestSSSDTunedSurvivesPush`) |

- **Authentik.** `duo_client` sets no timeout of its own and Authentik
  passes none. Authentik's front server cuts every request after the sum
  of its `timeout_http_read_header`, `timeout_http_read`,
  `timeout_http_write` and `timeout_http_idle` settings, 5 + 30 + 60 + 120
  = 215 s by default, with HTTP 408 (inferred from Authentik 2026.8.5
  source). A 240 s hold ended in that 408 after about 213 s.
- **SSSD's cutoff.** The PAM responder drops a client idle for longer than
  `client_idle_timeout` (60 s, checked every 30 s), and waiting on the
  backend counts as idle: a login waiting on its bind fails at ~90 s.
  Raising the setting moved the cutoff, to 120 s, which matches SSSD's fixed
  responder-to-backend call limit (inferred from SSSD 2.9.4 source).
- **SSSD's bind timeout.** `ldap_opt_timeout` (default 8 s) bounds the
  user's bind. When it expires, SSSD binds again with no retry limit, and
  each bind is a new Authentik flow and a new push. The outpost completes
  every abandoned bind in Authentik, so approving any of them is a real
  login. The binds go on after the PAM login has failed, until SSSD's
  backend stops (`TestSSSDDefaultTimeoutsLosePush` stops it).
  `ldap_opt_timeout = 90` sits above the push expiry and under the
  client-idle cutoff. It also bounds StartTLS and synchronous LDAP calls, so
  an unresponsive LDAP server holds a login for up to 90 s.

## Settled decisions

| Decision | Why |
|---|---|
| Speak Duo's Auth API, not a forked Authentik stage | Authentik stays stock and upgradable |
| Approve-only, no number matching | Impossible through the Duo stage; the gap is stated above |
| A pause blocks (`locked_out`), it doesn't mute | Authentik resubmits after every failure, so a mute leaves the attacker's challenge pending beside the user's |
| Frict stays thin; Authentik alerts | One place for policy and notifications |
| FCM carries random IDs and fixed text only | The push providers learn nothing about the login |
| Custom device signature, not RFC 9421 or WebAuthn | Neither platform ships the parsers; see [device-protocol.md](device-protocol.md) |
| Strict attestation by default | A software key or a repackaged app can't enroll |
| iOS enrollment carries an App Attest assertion over both keys and the user ID | App Attest can't attest Secure Enclave keys; its own key can vouch that the app sent them |
| SQLite (`modernc.org/sqlite`), Go standard library plus `golang.org/x/oauth2` and `github.com/boombuler/barcode` (QR) | One file to back up; few dependencies |
