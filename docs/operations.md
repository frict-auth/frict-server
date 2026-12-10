# Operations

Running frict-server after [install.md](install.md). Blocks run in `( … )`
and read their inputs from shell variables, like install.md's.

## Deploy a new version

Deploy by hand or approve the GitHub deploy, as in
[install.md](install.md#3-deploy). `frict-deploy` refuses a build older
than the running one; to go back on purpose, deploy a newer build of the
old code (with GitHub deploys, revert on `main`). Run the
[installer](install.md#1-install-frict-server-frict-host) again whenever
`deploy/` changes; deploys don't.

The deploy's output ends with one of:

| Message | State |
|---|---|
| `OK` | The new version is running and healthy. |
| `REFUSED` | Nothing changed. |
| `WENT BACK` | The previous version is running. |
| `SERVER IS DOWN` | Nothing is serving. |

frict-server refuses a database newer than it knows. If the failed version
migrated it, going back fails, the output says so and names the backup to
[restore](#restore).

## Logs

frict-server's log is not in the GitHub job's log, which is public. On the
Frict host:

```bash
( set -e; cd /srv/frict; sudo docker compose logs --since 1h frict-server )
```

`/srv/frict/logs/` keeps each deploy's output and the log of any container
it replaced or that failed. Rejected requests are `level=WARN msg=security`
lines ([design.md](design.md#security-log)).

## Backups and retention

Each deploy that replaces the container first saves `/data` to
`/srv/frict/backups/<stamp>.tar`. A successful deploy keeps the backups and
logs of the newest 5 deploys, its own among them, and deletes older ones; a
failed deploy deletes nothing. Files whose names don't start with a deploy
stamp are left alone. There is no other backup: copy `/srv/frict/data`
off the host if you need one between deploys. What frict-server deletes on
its own: [design.md](design.md#retention).

### Restore

Restoring loses everything written since the backup. Set `backup` to a file
name in `/srv/frict/backups/`, then on the Frict host:

```bash
(
set -e
: "${backup:?file name in /srv/frict/backups, e.g. 20261130T101500Z-0123456789ab.tar}"
cd /srv/frict
sudo test -e "backups/$backup"
sudo docker compose stop
sudo rm -f data/frict.db data/frict.db-wal data/frict.db-shm
sudo tar --numeric-owner -xf "backups/$backup"
sudo docker compose up --detach --force-recreate
)
```

`/srv/frict/.env` names the version that starts. To restore a backup older
than the last deploy, first set `FRICT_DIGEST` there to the version that
wrote it: the one deployed before the backup's own deploy.

## Upgrade Authentik

Run only Authentik versions `main` tests (`e2e/compose.yaml`), one release
at a time, to the latest patch of each. The `duo_client` CA bundle path
contains the image's Python version, so after every upgrade check that the
[mount](install.md#5-ca-bundle-in-authentik-authentik-host) still targets
it, in the server and the worker:

```bash
(
set -e
cd "${authentik:?directory of the Authentik compose.yaml}"
path=$(docker compose exec -T worker python -c 'import duo_client.client as c; print(c.DEFAULT_CA_CERTS)')
echo "$path"
docker compose config | grep -cxF "        target: $path"
)
```

Expect the path, then `2`. Anything less: fix the mount target, recreate
the containers, then run install.md's TLS check again.

## Authentik notifications

frict-server answers the Duo API; alerting is Authentik's job.

### Alert on "I didn't start this"

Frict reports it as Duo status `fraud`, which Authentik records in its
`login_failed` event. Create this expression policy:

```python
event = request.context.get("event")
if not event or event.action != "login_failed":
    return False
args = event.context.get("auth_method_args") or {}
return (args.get("duo_response") or {}).get("status") == "fraud"
```

Bind it to a notification rule with a transport: Events → Notification
Rules → expand the rule's row → Create or bind… → existing policy. A rule
with no transport, or no enabled policy binding, does nothing.

Don't alert on `locked_out`: while a pause lasts, the login page resubmits
by itself dozens of times a minute.

### Configuration-error emails

Authentik's login page re-sends the Duo request after every failure
([goauthentik/authentik#11368](https://github.com/goauthentik/authentik/issues/11368)).
After a phone is removed, each retry is a `configuration_error`, and the
default rule `default-notify-configuration-error` (email and local, to the
authentik Admins group) emails the admins once per retry.

- Disable that rule's policy binding, and add your own rule bound to
  `default-match-configuration-error` with the local transport only. Edits
  to the default rule's transports are undone when its blueprint is
  re-applied.
- Give `akadmin` a real email address or none; its default is
  `root@example.com`.

## Test push

Sends one real push to an enrolled phone without signing in. The block
makes the Duo-signed `POST /auth/v2/auth` that Authentik's Duo stage makes,
from Authentik's worker container, so every safeguard applies: the push
cap, the "I didn't start this" pause and the minimum app version.

**Its effects are real.** Each push counts toward `FRICT_PUSH_CAP` until
one is approved, and two "I didn't start this" answers within
`FRICT_NOT_ME_WINDOW` pause the user's logins for `FRICT_PAUSE`. Test with
Approve or Deny.

It runs on a host that holds both Authentik's compose project and
`/srv/frict`, as a user with sudo who can run `docker compose` there. Set
`username` to the Authentik username and `authentik` to the directory of
Authentik's `compose.yaml`. Leave `pick` unset: with one Frict device the
block pushes to it; with more, or none, it lists them and exits, and you
set `pick` to one of them and run it again.

```bash
(
set -euo pipefail
: "${username:?Authentik username}" "${authentik:?directory of the Authentik compose.yaml}"
pick=${pick-}
frict=/srv/frict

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
if [[ -z $pick ]]; then [[ $(wc -w <<<"$ids") == 1 ]] && pick=$ids; fi
grep -qxF -- "${pick:-none}" <<<"$ids" || { printf 'Frict devices on %s for %s:\n%s\nSet pick to one of these and run again.\n' "$host" "$username" "${ids:-none}" >&2; exit 1; }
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

It prints the device, then frict-server's answer once the phone answers or
the push expires. The phone shows "Frict test push", the username and
"Sent by: frict-test-push". The client secret reaches the worker over
stdin only, never as an argument or environment variable.

| Case | Output | Exit |
|---|---|---|
| Approve | `"result": "allow", "status": "allow"` | 0 |
| Deny | `"result": "deny", "status": "deny"` | 1 |
| I didn't start this | `"result": "deny", "status": "fraud"` | 1 |
| No answer | `"result": "deny", "status": "timeout"`, after the TTL | 1 |
| Paused or capped | `"result": "deny", "status": "locked_out"`, at once, no push | 1 |
| App below its platform's minimum version | `"result": "deny", "status": "deny"`, "Frict on the phone is out of date…" | 1 |
| Device unknown to frict-server | `frict-test-push: Received 400 Invalid request parameters: user_id` | 1 |
| Wrong client secret | `frict-test-push: Received 401 Invalid signature in request credentials` | 1 |
| No device, or several and no `pick` | the device list and `Set pick to one of these and run again.` | 1 |

## Minimum app version

Each platform has its own minimum: `FRICT_MIN_APP_VERSION_ANDROID`
(versionCode) and `FRICT_MIN_APP_VERSION_IOS` (CFBundleVersion). Raise one
only once that version is on Google Play or the App Store: until a phone
updates, its user can't sign in with Frict
([device-protocol.md](device-protocol.md#app-version)). frict-server
refuses to start while `FRICT_MIN_APP_VERSION` is set, since it names no
platform.

## Several phones on one account

Authentik pushes to one Duo device per login, not to all of them: its
validation stage offers one challenge per device class. Which phone it
picks isn't defined; in practice it tends to alternate after each approval.
A lost phone can therefore keep receiving every push for that account.
Delete it from the user's Duo devices in Authentik, and keep a second
factor of another type (TOTP or WebAuthn) for that case.

## Remove stale devices

A phone removed in the app stays listed in Authentik and gets the 400 at
once, with no push; frict-server logs `reason=unknown_user`. To find stale
devices, run the test push with `pick` set to each listed ID in turn: those
that return 400 are stale. Delete them from the user's Duo devices in
Authentik (Directory → Users → the user → MFA Authenticators; path
untested).

## Recovery

A broken Duo stage (frict-server down, wrong secret, a stale CA mount)
fails every login that uses it, the admin's included. The way back in is
shell access to the Authentik host. Per
[Authentik's docs](https://docs.goauthentik.io/troubleshooting/login/)
(untested here), a recovery key logs `akadmin` in without the login flow:

```bash
( set -e; cd "${authentik:?directory of the Authentik compose.yaml}"; docker compose run --rm server create_recovery_key 1 akadmin )
```

Open the printed path on Authentik's URL, then fix the stage or the
validation stage's device classes. Anyone with the link is `akadmin`
for its lifetime (here 1 year): delete its token (Directory → Tokens and
App passwords) once done.
