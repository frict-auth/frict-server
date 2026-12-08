# Device protocol

The API between the Frict app and `frict-server`. Authentik
never sees it; it speaks Duo's Auth API on `/auth/v2/*`.

## Choice: a small custom signature, not RFC 9421 or WebAuthn

Only our app talks to this API, so a standard buys no interoperability here.
What it would cost:

- **RFC 9421 HTTP Message Signatures** (`ecdsa-p256-sha256`) needs a
  Structured Fields (RFC 8941) parser and serializer for `Signature-Input`,
  plus `Content-Digest` (RFC 9530) for the body. Neither the Go standard
  library nor Android ships one, so both sides would hand-write them: more
  custom code than the scheme below. It also wants the signature as raw
  `r||s`, while Android's `SHA256withECDSA` and Go's `ecdsa.VerifyASN1` both
  use ASN.1 DER, so both sides would convert.
- **WebAuthn-style** signing (`authenticatorData || sha256(clientDataJSON)`)
  carries fields (RP ID hash, flags, sign counter, origin) that mean nothing
  outside a browser authenticator.

So the device signs one fixed byte string, the same shape as Duo's sig v5
that `internal/duosig` already verifies, with ECDSA P-256 / SHA-256 and DER
signatures: the formats both platforms produce and consume natively.

## Keys

Each device holds two non-exportable P-256 keys in StrongBox or the TEE on
Android, in the Secure Enclave on iOS:

| Key | User auth | Signs |
|---|---|---|
| `device_key` | none | enroll, challenge fetch, poll, FID update, removal |
| `approval_key` | biometric on every use | answers only |

Two keys because the approval key needs a biometric on every use, and FID
updates and polls run in the background with no user present.
Fetching a challenge's details also must not cost a fingerprint before the
user has seen what they are approving. Only an answer needs the user.

Public keys travel as X.509 SubjectPublicKeyInfo DER (`PublicKey.getEncoded()`
on Android, `x509.ParsePKIXPublicKey` in Go), base64url without padding.

An iPhone also holds an App Attest key per account, which signs only its
enrollment (see `enroll`).

## Request signing

Every device request is `POST` with a JSON body (possibly `{}`) and no query
string. It carries:

```
Authorization: Frict-P256 <user_id>:<unix_seconds>:<signature>
```

- `user_id`: the Duo user ID Frict issued at `/auth/v2/enroll`: `DU`
  followed by exactly 26 base32 characters (`A-Z`, `2-7`). One device per
  user, so outside enroll it names the key to verify with. The server
  rejects anything else before it looks at the signature.
- `unix_seconds`: the signing time, 1 to 12 decimal digits.
- `signature`: base64url (no padding) ASN.1 DER ECDSA-SHA256 over the
  signed bytes below.

Signed bytes, UTF-8, joined by `\n`:

```
frict-device-v1
<user_id>
<unix_seconds>
<path>
<body>
```

The layout can't be read two ways: the tag, `user_id` (base32), `unix_seconds`
(digits) and `path` (one of the fixed routes below) can't contain `\n`, so
the first four `\n` end the first four fields, and the body is everything
after the fourth, newlines included.

| Field | Why |
|---|---|
| `frict-device-v1` | A signature made for this API can't be valid anywhere else, including a later version of it. |
| `user_id` | Binds the request to one user. At enroll the key to verify with comes from the body, so without this a valid signature says nothing about which user it is for. |
| `unix_seconds` | Bounds replay: see Verification. |
| `path` | Binds the signature to one endpoint, so an answer can't be replayed as an FID update. |
| `body` | Binds the parameters. Last, so no separator inside it is ambiguous. |

Left out, and why that is safe:

| Omitted | Why |
|---|---|
| Method | The server routes only `POST` on these paths; any other method is rejected before verification. |
| Host | Outside enroll, the server verifies against a key it stored at that user's enrollment, which no other server holds. An enroll request carries an activation code that only the issuing server knows and that is single use. |
| Nonce | Replay is bounded by the time window and single-use state; see Replay. |

### Verification

The server, in this order:

1. Parses the header. `user_id` and `unix_seconds` must match the formats
   above.
2. Checks freshness on the header's `unix_seconds`: more than 5 minutes from
   the server's clock, either way, is rejected. There is no other time
   field.
3. Rebuilds the signed bytes from the tag, the header's `user_id`, the
   header's `unix_seconds`, the request path and the raw body as received.
4. Verifies the signature with the key the path calls for. At enroll that is
   the body's `device_key`, and the user is fixed by the activation code
   (see `enroll`).

Outside enroll, the key is the header user's stored `approval_key` for
`/device/v1/answer` and `device_key` otherwise. Any failure is answered `401`,
without saying which part failed. The one exception: `remove` for a user
with no enrolled device is `404` (`remove` below).

### Replay

TLS already stops an on-path replay. The signature scheme limits what a
captured request (a proxy log, a debug dump) is worth:

- **Answers** name their `challenge_id`, and a challenge leaves `pending` once,
  atomically. A replayed answer finds it answered or expired and gets `409`.
  Single use is what stops this, not the time window, which outlasts the
  challenge's 60–120 s expiry.
- **Enroll** carries a single-use activation code.
- **Removal** replayed finds the enrollment gone and gets `404`. A captured
  poll has the same `{}` body as a removal; the signed `path` keeps it from
  being replayed as one.
- **Fetch and poll** are reads; a replay within 5 minutes returns what the
  original did.
- **FID update** replayed within 5 minutes can set an FID the device has since
  replaced. The device fixes it on its next update; the worst case is missed
  pushes, which polling covers.

A server-issued nonce would close the last two, at the cost of a round trip
and server state on every request. Not worth it for a read and an FID.

### App version

Every request, enroll included, also carries the app's version, its
`versionCode` on Android and its `CFBundleVersion` on iOS, a decimal
integer from 1 to 2100000000 with no sign or leading zero:

```
Frict-App-Version: 1000
```

It is not part of the signed bytes. It asks an outdated app to update; it
is not a security control: a client that lies about it gains nothing a
current app doesn't have. Attestation, not this header, decides which app
may enroll. An iPhone's App Attest attestation may carry the build's
`CFBundleVersion`; then the enroll request's header must be that value.

Each device is held to its platform's minimum, `FRICT_MIN_APP_VERSION_ANDROID`
or `FRICT_MIN_APP_VERSION_IOS` (unset or `0`: no minimum). The platform is
the enroll request's: Android with `attestation`, iOS with `app_attest`.
A request whose
header is missing, malformed, repeated or below the minimum is answered
`426 {"error": "app_update_required", "min_version": <minimum>}` and does
nothing else. `remove` is exempt: an outdated app can always remove its
enrollment. The check comes after verification: a request that fails it
gets `401` as before and learns nothing from it.
Enroll checks it after attestation and before spending the activation
code: attestation is what shows the request comes from the Frict app, and
the unspent code lets the user update and enroll with the same QR within its
`valid_secs`. The app shows the user that it needs an update.

The server stores the version from each verified request (`0` when there is
none) as the device's last seen version, and `/auth` refuses to push to a
device whose last seen version is below the minimum (Login below). Each
refused request logs a `WARN` line `app update required` with `endpoint`,
`reason` (`missing`, `malformed` or `below_minimum`), `app_version`,
`min_app_version`, `user_id` and `platform`. It is not a security event.

## Endpoints

All under `https://<api host>/device/v1/`. Responses are JSON. Errors are
`{"error": "<code>"}` with a matching HTTP status:

| Status | `error` | When |
|---|---|---|
| 400 | `bad_request` | The body doesn't parse, has unknown or missing fields, or a value outside those listed below. |
| 401 | `unauthorized` | Any verification failure, including a user with no enrolled device (never enrolled or removed), except on `remove`. |
| 404 | `not_found` | See each endpoint. |
| 409 | `not_pending` | `answer` only. |
| 426 | `app_update_required` | The app is older than the server's minimum (App version); the body also carries `min_version`. Never from `remove`. |

The signature is checked before the app version and the body, so an
unsigned or badly signed request gets `401` whatever its version and body.

### Activation (Duo side)

Authentik's Duo setup stage calls `/auth/v2/enroll` with only `username`
(`duo_client/auth.py:43-67`, called from
`authentik/stages/authenticator_duo/stage.py:57`). Frict answers:

| Field | Value |
|---|---|
| `user_id` | A new `DU` + 26 base32 user ID. Every call creates a new user. |
| `activation_code` | The app link `frict://enroll?code=<code>&host=<api host>&user_id=<user_id>`. Authentik renders it as a link (`web/src/flow/stages/authenticator_duo/AuthenticatorDuoStage.ts`). |
| `activation_barcode` | A QR code of the same link as a `data:image/png;base64,` URL (error correction M, 4-module quiet zone). Authentik renders it as an image source. |
| `username` | As sent. |
| `valid_secs` | `900`. Authentik sends no `valid_secs`. |

`<code>` is 128 random bits as 26 base32 characters. The server keeps only
its SHA-256. It enrolls one device, within `valid_secs`.

`/auth/v2/enroll_status` gets `user_id` and that link back
(`stage.py:85-87`, and every 3 s from the setup page through
`api.py:95-106`) and answers `waiting` while the code is unclaimed and
unexpired, `success` once a device has enrolled with it (also after
expiry), and `invalid` otherwise. The page submits on `success`.

### `enroll` (signed with `device_key`)

The app reads `host`, `user_id` and `code` from the activation link, sends
`user_id` in the `Authorization` header and `code` as `activation_code`.

```json
{
  "activation_code": "…",
  "device_key": "<SPKI, base64url>",
  "approval_key": "<SPKI, base64url>",
  "attestation": {
    "device_key": ["<cert DER, base64url>", "…"],
    "approval_key": ["…"]
  },
  "fid": "…"
}
```

| Field | Why |
|---|---|
| `activation_code` | Proves the device scanned this user's QR. Single use; it expires with Duo's `valid_secs`. |
| `device_key`, `approval_key` | See Keys. |
| `attestation` | Android only. Each key's Android Keystore attestation chain, leaf first, as base64url DER, stored as sent. Each key is generated with the activation code as its attestation challenge, binding the chain to this enrollment. The server verifies both chains before spending the code ([design.md](design.md#enrollment)). |
| `fid` | Where to push. |

An iPhone sends `app_attest` in place of `attestation`; a body with both or
neither is refused:

```json
"app_attest": {
  "key_id": "<App Attest key ID, base64url>",
  "attestation": "<attestation object, base64url>",
  "assertion": "<assertion, base64url>"
}
```

App Attest can't attest the Secure Enclave keys, only its own key. So the
app makes an App Attest key for the account and:

1. attests it with `clientDataHash` = SHA-256 of the activation code
   (`DCAppAttestService.attestKey`);
2. asserts with it over these UTF-8 bytes, joined by `\n`
   (`DCAppAttestService.generateAssertion`, `clientDataHash` = their
   SHA-256):

   ```
   frict-app-attest-enroll-v1
   <user_id>
   <activation_code>
   <device_key>
   <approval_key>
   ```

   `user_id` is the header's; the code and both keys are exactly as the
   body carries them.

`key_id` is the 32 bytes `generateKey` returns as base64; the app re-encodes
them as base64url. The server stores `app_attest` as sent and follows
Apple's "Validating apps that connect to your server": the attestation's
chain ends in the Apple App Attestation Root CA, its nonce is
SHA-256(`authData` ‖ SHA-256(activation code)), its RP ID is the SHA-256 of
an App ID in `FRICT_IOS_APP_IDS`, its counter is 0, its aaguid is
production's (or development's, with `FRICT_APP_ATTEST_ENV=development`),
its credential ID and the hash of its key are `key_id`, and its validation
category, if present, is TestFlight or App Store (or development-signed,
with `development`). Then the assertion must verify with that key over
the bytes above, with the same RP ID and a counter above 0. A changed key,
user ID or code fails the signature.

The user is the one `/auth/v2/enroll` issued this activation code for; the
server looks it up by the code and never takes it from the header. If the
header's `user_id` differs from that user, the request is rejected `401`.
Because `user_id` is also signed, a device holding its own valid code can't
enroll its keys under another user. The signature is checked against the
`device_key` in the body: proof that the device holds it. Answer:
`200 {"username": "…"}`, the username Authentik enrolled the user with, for
the app to label the account. Nothing else uses it: the server knows the
user only by `user_id`. After this, Authentik's `enroll_status` for the user reports `success`.

Every failure is `401 {"error": "unauthorized"}`: a bad header, timestamp or
signature, a body with unknown or missing fields or a key that is not
P-256, an attestation that doesn't hold, and an activation code that is
unknown, expired, already used or issued for another user. When the server
can't get Google's revocation list it answers `503 {"error": "unavailable"}`
and the code stays unspent: retry. An app below the minimum version gets
`426` once attestation holds, also with the code unspent (App version).

### Login (Duo side)

Authentik's Duo validation stage calls `/auth/v2/auth` synchronously with
`factor=auto`, `async=0`, `user_id`, `ipaddr`, `type`, `display_username`,
`device=auto` and `pushinfo`
(`authentik/stages/authenticator_validate/challenge.py:276-290`). Frict
answers `400` (`stat: FAIL`, code `40002`) for `async=1`, a factor other
than `auto` or `push`, or a `user_id` with no enrolled device, never
enrolled or removed: Duo's "invalid parameter value", which its `/auth`
docs give for a user that does not exist. Authentik records
that as a configuration error (`challenge.py:307-314`).

Otherwise Frict creates a challenge and holds the call open until the
device answers, the challenge expires (`FRICT_CHALLENGE_TTL`, 60–120 s,
default 60 s), or Authentik's request ends. A challenge leaves `pending`
when it is answered, or becomes `expired` when it times out or the call
ends, so the device never sees a challenge nobody is waiting on.

The response is `stat: OK` with Duo's `result`, `status` and `status_msg`.
Authentik reads only `result` (`challenge.py:292`) but records the whole
response in its `login_failed` event on a deny (`challenge.py:294-305`,
under `auth_method_args.duo_response`), so the `status` values are Duo's
own (duo.com/docs/authapi, `/auth` status values):

| Outcome | `result` | `status` | `status_msg` |
|---|---|---|---|
| approve | `allow` | `allow` | `Success. Logging you in...` |
| deny, `cancel` | `deny` | `deny` | `Login request denied.` |
| deny, `not_me` | `deny` | `fraud` | `Login request reported as fraudulent.` |
| expired | `deny` | `timeout` | `Login timed out.` |
| app below the minimum version | `deny` | `deny` | `Frict on the phone is out of date: update it from Google Play, open it, then sign in again.`, or `the App Store` for an iPhone |
| refused by a safeguard | `deny` | `locked_out` | Which safeguard: pushes are paused, or the push cap is reached. |

A device whose last seen app version is below its platform's minimum gets
no push: `/auth` denies at once, before the safeguards, and logs
`push refused` with `lock=outdated`. Authentik shows the user only "Duo
denied access"; the `status_msg` is in its `login_failed` event. A device
that has sent no version has last seen version `0` until its next request.
The app sends a request at every start, so opening the updated app is
enough.

A safeguard ([design.md](design.md#safeguards)) can refuse `/auth` before
any challenge exists: it answers at once with `locked_out`, which Duo documents as "The
user has been disabled due to authentication failures" with result `deny`
(duo.com/docs/authapi, `/auth` response formats). In the order checked:

1. **Paused.** Within `FRICT_PAUSE` of the `not_me` deny that made
   `FRICT_NOT_ME_COUNT` of them within `FRICT_NOT_ME_WINDOW`. An approval
   does not reset the count.
2. **Capped.** `FRICT_PUSH_CAP` pushes since the last approval, and the
   last push was under `FRICT_PUSH_COOLDOWN` ago. An approval resets the
   count.

### `challenge` (signed with `device_key`)

Request `{"challenge_id": "<22 chars>"}`. The ID is 16 random bytes,
base64url without padding. The push carries this ID and the user ID (see
Push).

Response:

```json
{"challenge_id": "…", "username": "…", "ipaddr": "203.0.113.7",
 "pushinfo": "Domain=…&Application=…", "type": "authentik Login request",
 "created": 1762345678, "expires": 1762345768}
```

`username` (Authentik's `display_username`), `ipaddr`, `pushinfo` and
`type` are passed through from Authentik's `/auth` call as sent; any of
them may be empty. `created` and `expires` are unix seconds.
`404` if the ID is unknown, belongs to another user, or is no longer
pending.

### `pending` (signed with `device_key`)

Request `{}`: an object with no fields. Response
`{"challenge_ids": ["…"], "poll_interval": 5}`: the user's pending,
unexpired challenges, oldest first (an empty list when there are none), and
how many seconds to wait before polling again (server-set, as in CIBA).

### `answer` (signed with `approval_key`)

```json
{"challenge_id": "…", "decision": "deny", "reason": "not_me"}
```

| Field | Values |
|---|---|
| `decision` | `approve` or `deny` |
| `reason` | Required with `deny`, absent with `approve`: `not_me` ("I didn't start this": Authentik gets Duo's `fraud`, and enough of them pause pushes, see [design.md](design.md#safeguards)) or `cancel`. |

Any other combination, including `deny` with no `reason`, is `400`.
`200 {}` on success; `409` if the challenge was already answered or has
expired, however recently; `404` if the ID is unknown or belongs to another
user. Only the first answer counts.

### `fid` (signed with `device_key`)

Request `{"fid": "…"}`, a non-empty string. `200 {}`; pushes go to this FID
from then on. A dead FID reported by FCM clears only the stored FID, never
the enrollment: the device keeps polling and answering, and gets pushes
again once it sends a FID.

### `remove` (signed with `device_key`)

Request `{}`: an object with no fields. Deletes the user's enrollment and
everything stored for it: the device, its keys and FID, and every challenge
with what Authentik sent for it. Answer: `200 {}`, whatever the app version
(App version).

After it, the device's keys verify nothing, and `/auth/v2/auth` for the user
ID gets `400`, code `40002` (Login above); Frict does not tell Authentik.
An `/auth/v2/auth` waiting on a challenge the device answered before
removing still gets that answer.
The user ID is not reused: enrolling again goes through Authentik's setup
stage, which creates a new user.

A well-formed removal within the 5-minute window for a user ID with no
enrolled device (never enrolled, or already removed) gets
`404 {"error": "not_found"}`. The server looks the user up before checking
the signature, since there is no stored key to check it with, so anyone
can learn whether a user ID is enrolled. User IDs carry at least 128
random bits (`crypto/rand.Text`), so this tells nothing to someone who
doesn't already hold one.

Every other failure is `401 {"error": "unauthorized"}`, as on every
endpoint: a bad header or signature, a signature for another endpoint, a
clock more than 5 minutes off. The enrollment is untouched. The app treats
`200` and `404` as removed and retries on `401`. A body other than `{}`
gets `400`.

## Push

A push wakes the app; it never says what to approve. Each is an FCM HTTP v1
data message to the device's FID, with Android priority `high`, which FCM
tries to deliver at once, waking a device in Doze. FCM may deprioritize
high-priority messages that don't lead to a user-visible notification, so
the app shows one for each (firebase.google.com/docs/cloud-messaging/android-message-priority).
One `data` payload, sent when `/auth/v2/auth` creates a challenge for the
user: `{"challenge_id": "<22 chars>", "user_id": "DU…"}`. `challenge_id` is
16 random bytes, base64url without padding, the same ID `pending` lists.
`user_id` is the user ID issued at enrollment; one phone has one FID for all
its accounts, so the app asks only the server of the account with that ID.
The app fetches everything else with a signed `challenge` request, so
Google sees two random IDs and never who is signing in to what.

A device enrolled from iOS gets the same message plus an `apns` block
(FCM v1 `ApnsConfig`), because iOS delivers a data-only push only at
`apns-priority` 5, which it may delay:

```json
"apns": {
  "headers": {"apns-priority": "10", "apns-push-type": "alert"},
  "payload": {
    "aps": {"alert": {"title": "Sign-in request", "body": "Tap to approve or deny"}},
    "challenge_id": "…", "user_id": "DU…"
  }
}
```

The alert text is fixed: it never names the account, host, IP address or
user. `challenge_id` and `user_id` sit beside `aps`, where APNs carries
custom keys, so the app routes a tap like an Android push
(firebase.google.com/docs/reference/fcm/rest/v1/projects.messages,
developer.apple.com/documentation/usernotifications/generating-a-remote-notification).

Push is best effort. `/auth` doesn't wait on it, and a failed push changes
nothing about the challenge; the app finds it by polling `pending` at
`poll_interval`. A refused `/auth` sends no push, and a device with no
stored FID gets none. FCM's `UNREGISTERED` (HTTP 404), or
`INVALID_ARGUMENT` (HTTP 400, which for these fixed payloads can only be
about the FID), clears the stored FID; other errors leave it.

The server pushes only when `FRICT_FCM_PROJECT_ID` and
`FRICT_FCM_CREDENTIALS_FILE` are set. Without them it runs poll-only and
logs that at startup.
