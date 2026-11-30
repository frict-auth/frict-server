# Test push

Sends one real push to an enrolled phone without signing in. The block makes
the Duo-signed `POST /auth/v2/auth` that Authentik's Duo stage makes, from
Authentik's worker container, so it goes through every safeguard exactly like
an Authentik login: the push cap, the Not-me count and pause, and the minimum
app version.

**Its effects are real.** Each push counts toward `FRICT_PUSH_CAP` until one
is approved. Two Not-me answers within `FRICT_NOT_ME_WINDOW` (1 h) pause that
user's logins for `FRICT_PAUSE` (30 min), and nothing lifts the pause early.
Test delivery with Approve or Deny.

## Run it

On the deployment server, as a user with sudo who can run `docker compose` in
Authentik's directory. Set `username` to the Authentik username and
`authentik` to the directory of Authentik's `compose.yaml`. Leave `pick`
empty: with one Frict device the block pushes to it; with more, or none, it
lists them and exits, and you set `pick` to one of them and run it again.

```bash
(
set -euo pipefail
username=CHANGE_ME
pick=
frict=/srv/frict
authentik=~/authentik

cd "$authentik"
rows=$(docker compose exec -T postgresql sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -tA -F " " -v ON_ERROR_STOP=1 -v u="$1"' sh "$username" <<'SQL'
SELECT d.duo_user_id, s.api_hostname FROM authentik_stages_authenticator_duo_duodevice d
JOIN authentik_core_user u ON u.id = d.user_id
JOIN authentik_stages_authenticator_duo_authenticatorduostage s ON s.stage_ptr_id = d.stage_id
WHERE u.username = :'u';
SQL
)
host=$(sudo sed -n 's/^FRICT_API_HOSTNAME=//p' "$frict/frict.env")
client_id=$(sudo sed -n 's/^FRICT_CLIENT_ID=//p' "$frict/frict.env")
ids=$(awk -v h="$host" '$2 == h { print $1 }' <<<"$rows")
if [[ -z ${pick:-} ]]; then [[ $(wc -w <<<"$ids") == 1 ]] && pick=$ids; fi
grep -qxF -- "${pick:-none}" <<<"$ids" || { printf 'Frict devices on %s for %s:\n%s\nSet pick=<one of these> and run again.\n' "$host" "$username" "${ids:-none}" >&2; exit 1; }
user_id=$pick
echo "Pushing to $username ($user_id) via $host; answer on the phone within the challenge TTL."
sudo cat "$frict/secrets/duo-client-secret" | docker compose exec -T worker python3 -c '
import json, sys, urllib.parse, duo_client
client_id, host, user_id, username = sys.argv[1:]
secret = sys.stdin.read().strip()
try:
    r = duo_client.Auth(client_id, secret, host).auth("push", user_id=user_id, display_username=username,
        type="Frict test push", pushinfo=urllib.parse.urlencode({"Sent by": "frict-test-push"}), device="auto")
except RuntimeError as e:
    sys.exit(f"frict-test-push: {e}")
print(json.dumps(r))
sys.exit(r["result"] != "allow")
' "$client_id" "$host" "$user_id" "$username"
)
```

It prints the device it pushes to, then frict-server's answer once the phone
answers or the push expires (`FRICT_CHALLENGE_TTL`, 60 s by default). The
phone shows "Frict test push", the username, and "Sent by: frict-test-push".

The client secret goes from its file through `sudo cat` to the worker's
stdin. It is never an argument or an environment variable, so it is not in
`ps`, `/proc` or shell history.

## Results

| Case | Output | Exit |
|---|---|---|
| Approve | `"result": "allow", "status": "allow"` | 0 |
| Deny | `"result": "deny", "status": "deny"` | 1 |
| Not me | `"result": "deny", "status": "fraud"` | 1 |
| No answer | `"result": "deny", "status": "timeout"`, after the TTL | 1 |
| Paused or capped | `"result": "deny", "status": "locked_out"`, at once, no push | 1 |
| App below `FRICT_MIN_APP_VERSION` | `"result": "deny", "status": "deny"`, "Frict on the phone is out of date…" | 1 |
| Device unknown to frict-server | `frict-test-push: Received 400 Invalid request parameters: user_id` | 1 |
| Wrong client secret | `frict-test-push: Received 401 Invalid signature in request credentials` | 1 |
| No device, or several and no `pick` | the device list and `Set pick=<one of these> and run again.` | 1 |

## Stale devices

A phone removed in the app but still listed in Authentik gets the 400 at
once, with no push, and frict-server logs `reason=unknown_user`. To find
stale devices, run the block with `pick` set to each listed ID in turn: those
that return 400 are stale. Delete them from the user's Duo devices in
Authentik.
