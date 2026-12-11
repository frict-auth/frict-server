# Install

Sets up frict-server, points Authentik's Duo stages at it and enrolls a
first phone. Then: [operations.md](operations.md); LDAP logins:
[ldap.md](ldap.md). Anyone may run Frict under the GNU GPL v3; nobody
supports third-party deployments. Read the [limits](design.md#limits)
first: the Play app gets pushes only from its publisher's servers, and
enrollment needs the app's signing digests.

Blocks run in `( … )` and stop if an input variable is unset.

## Requirements

- Authentik at the version `main` tests (`e2e/compose.yaml`).
- A Linux Frict host with Docker Compose, `curl`, `openssl`, sudo, and
  `sshd` for deploys from GitHub.
- A public DNS name (here `frict.example.org`) pointing straight at the
  Frict host, with HTTPS on port 443 (`duo_client` takes no port). A CDN
  terminating TLS breaks [what Authentik accepts](#5-ca-bundle-in-authentik-authentik-host).
- A reverse proxy on the Frict host. `deploy/compose.yaml` publishes
  frict-server on `127.0.0.1:8081` and trusts `X-Forwarded-For` only from
  `10.231.0.1`, its network's gateway, where a proxy on the host comes
  from. Another layout needs its own `compose.yaml`.

## 1. Install frict-server (Frict host)

Set the inputs; `key` is the line [GitHub deploys](#github-deploys-workstation)
prints, empty to deploy by hand:

```bash
{
read -rp 'API hostname (e.g. frict.example.org): ' host
read -rp 'Deploy public key line (empty for none): ' key
}
```

Then, as a user with sudo:

```bash
(
set -e
: "${host:?API hostname, e.g. frict.example.org}"
dir=$(mktemp -d)
trap 'rm -rf "${dir:?}"' EXIT
cd "$dir"
curl -fsSLo install.sh -H 'Accept: application/vnd.github.raw+json' \
  https://api.github.com/repos/frict-auth/frict-server/git/blobs/fb0bcdfa3f49c7a6cca2539d1ee98169989b0ace
echo '10e36aa0f25e57086ce1ae66e264be878a9395637f5737f1499aac89bcfab7fc  install.sh' | sha256sum --check --strict
sudo bash install.sh "$host" "${key-}"
)
```

The URL names `deploy/install.sh` by its git blob id, and `sha256sum`
checks it before anything runs as root. It installs user `frict-deploy`
(no password, not in `docker`; the deploy key, limited to running
`frict-deploy` through sudo, is its only way in), `/usr/local/bin/frict-deploy`
and its sudoers rule, and `/srv/frict`. It creates `frict.env` and the Duo
client secret only when missing, and keeps the data and the installed key.
Run it again whenever `deploy/` changes, with the same `host`.

It prints the Duo stage values and, for [GitHub
deploys](#github-deploys-workstation), `DEPLOY_HOST` and
`DEPLOY_KNOWN_HOSTS`.

Check the deploy user's groups and sudo rights:

```bash
(
id -nG frict-deploy
sudo -l -U frict-deploy | sed '1,/may run the following commands/d'
)
```

Expect `frict-deploy` alone (`docker` group membership is equivalent to
root), then `(root) NOPASSWD: /usr/local/bin/frict-deploy ""`.

## 2. Configure (Frict host)

`/srv/frict/frict.env` (`root:root`, mode 0600; edit with `sudoedit`)
comes from `deploy/frict.env.example`, which explains each variable;
`cmd/frict-server/main.go` documents them all. The installer fills the two
required ones; `compose.yaml` fixes paths, trusted proxy, strict
attestation and production App Attest.

| Variable | Set it when |
|---|---|
| `FRICT_APP_SIGNING_CERTS` | Before the first Android enrollment: [step 7](#7-app-identities-frict-host) |
| `FRICT_IOS_APP_IDS` | Before the first iOS enrollment: [step 7](#7-app-identities-frict-host) |
| `FRICT_MIN_APP_VERSION_ANDROID`, `FRICT_MIN_APP_VERSION_IOS` | A new app version must be required ([operations.md](operations.md#minimum-app-version)) |
| `FRICT_FCM_PROJECT_ID`, `FRICT_FCM_CREDENTIALS_FILE` | You have the FCM sender key of the Firebase project the app registers with ([limits](design.md#limits)) |
| `FRICT_CHALLENGE_TTL` | LDAP logins: ≤ 85 s ([ldap.md](ldap.md)) |
| the safeguards | Defaults and reasons: [design.md](design.md#safeguards) |

For push, install the sender key, with `fcm` set to its JSON file:

```bash
( set -e; sudo install -o 65532 -g 65532 -m 0400 "${fcm:?FCM sender key JSON file}" /srv/frict/secrets/fcm-sa.json )
```

After changing `frict.env` or the secrets, once deployed, restart:

```bash
( set -e; cd /srv/frict; sudo docker compose up --detach --force-recreate )
```

## 3. Deploy

`frict-deploy` takes one image digest, backs up `data/`, starts it and
goes back if it isn't healthy ([operations.md](operations.md#deploy-a-new-version)).

### By hand (Frict host)

Images are tagged with the full SHA of the `main` commit they are built
from: a deploy workflow run whose build job passed. Set `commit` to one
and print its digest (needs `docker buildx`):

```bash
( set -eo pipefail; docker buildx imagetools inspect "ghcr.io/frict-auth/frict-server:${commit:?full commit SHA}" | sed -n 's/^Digest: *//p' )
```

With `digest` set to the printed `sha256:…`, deploy:

```bash
( set -e; sudo /usr/local/bin/frict-deploy "${digest:?sha256:… of the image}" )
```

Expect `OK: ghcr.io/frict-auth/frict-server@sha256:… is running and healthy.`

### GitHub deploys (workstation)

`.github/workflows/deploy.yml` runs on pushes to `main` that change the
image inputs (`Dockerfile`, `go.mod`/`go.sum`, `cmd/`, `internal/`);
changes under `deploy/` ship by re-running the installer. It publishes the
image, waits for the approver, then sends the digest over SSH to
`frict-deploy`. Set up `production` before it first runs; GitHub creates
a missing environment unprotected. A fork also sets its package in
`IMAGE` (`deploy.yml`) and `image` (`deploy/frict-deploy`).

The blocks act on `repo`, the repository that deploys:

```bash
read -rp 'Repository (OWNER/REPO): ' repo
```

As a repository admin logged in to `gh`, with `approver` set to the GitHub
login of the one person who approves deploys:

```bash
(
set -e
id=$(gh api "users/${approver:?GitHub login of the approver}" --jq .id)
env=repos/${repo:?OWNER/REPO}/environments/production
gh api --method PUT "$env" --input - <<JSON
{"prevent_self_review": false,
 "reviewers": [{"type": "User", "id": $id}],
 "deployment_branch_policy": {"protected_branches": false, "custom_branch_policies": true}}
JSON
gh api "$env/deployment-branch-policies" --jq '.branch_policies[].name' | grep -qx main ||
  gh api --method POST "$env/deployment-branch-policies" -f name=main -f type=branch
)
```

Self-review is allowed because the approver is the only reviewer. In
Settings → Environments → production, clear **Allow administrators to
bypass configured protection rules** (no API for it), then check:

```bash
(
set -e
env=repos/${repo:?OWNER/REPO}/environments/production
gh api "$env" \
  --jq '{can_admins_bypass, rules: [.protection_rules[] | {type, prevent_self_review, reviewers: [.reviewers[]?.reviewer.login]}], deployment_branch_policy}'
gh api "$env/deployment-branch-policies" --jq '.branch_policies[] | {name, type}'
)
```

Expect `can_admins_bypass` false, one `required_reviewers` rule naming the
approver, `custom_branch_policies` true, and one policy: `main`, `branch`.

On your workstation, make the deploy key:

```bash
(
set -e
: "${repo:?OWNER/REPO}"
dir=$(mktemp -d)
trap 'rm -rf "${dir:?}"' EXIT
ssh-keygen -q -t ed25519 -N '' -C frict-deploy -f "$dir/key"
gh secret set DEPLOY_SSH_KEY --repo "$repo" --env production < "$dir/key"
cat "$dir/key.pub"
)
```

Run [step 1](#1-install-frict-server-frict-host) again with `key` set to
the printed line. Set `deploy_host` and `known_hosts` to the values it
prints after `DEPLOY_HOST:` (the SSH target) and `DEPLOY_KNOWN_HOSTS:`
(the Frict host's key), then save them:

```bash
(
set -e
gh variable set DEPLOY_HOST --repo "${repo:?OWNER/REPO}" --env production --body "${deploy_host:?DEPLOY_HOST value}"
printf '%s\n' "${known_hosts:?DEPLOY_KNOWN_HOSTS value}" | gh secret set DEPLOY_KNOWN_HOSTS --repo "$repo" --env production
)
```

To change the deploy key, make a new one and run step 1 again with it.

The Frict host pulls anonymously, so a fork's package must be public
(package settings → Change visibility); until then deploys end
`REFUSED: cannot pull` and change nothing.

## 4. Reverse proxy (Frict host)

The proxy terminates TLS for the API hostname with a certificate
`duo_client` accepts ([step 5](#5-ca-bundle-in-authentik-authentik-host)):

| Setting | Why |
|---|---|
| TLS 1.2 or later | Phones and `duo_client` connect with it |
| `X-Forwarded-For` set to the client address | frict-server takes the client IP for the security log and the phone from the last hop its trusted proxy names |
| read timeout above 120 s (e.g. 150 s), here **and on Authentik's vhost** | `/auth/v2/auth`, and Authentik's validate request with it, block until the phone answers, up to `FRICT_CHALLENGE_TTL` (≤ 120 s) |

An nginx example (`nginx -t` passes on nginx 1.31; certificate paths are
certbot's):

```nginx
server {
    listen 443 ssl;
    server_name frict.example.org;
    ssl_certificate     /etc/letsencrypt/live/frict.example.org/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/frict.example.org/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    location / {
        proxy_pass http://127.0.0.1:8081;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_read_timeout 150s;
    }
}
```

Check that it serves frict-server:

```bash
( set -e; curl -fsS "https://${host:?API hostname}/healthz"; echo )
```

## 5. CA bundle in Authentik (Authentik host)

Authentik's `duo_client` trusts only its own CA bundle, which lacks Let's
Encrypt's root ([design.md](design.md#tls)). Mount the host's system bundle
over it in the server **and** the worker. The target path contains the
image's Python version; print it, with `authentik` set to the directory of
Authentik's `compose.yaml`:

```bash
( set -e; cd "${authentik:?directory of the Authentik compose.yaml}"; docker compose exec -T worker python -c 'import duo_client.client as c; print(c.DEFAULT_CA_CERTS)' )
```

Add the mount to both services, with that path, and recreate them
(`docker compose up --detach`):

```yaml
    volumes:
      - /etc/ssl/certs/ca-certificates.crt:/ak-root/.venv/lib/python3.14/site-packages/duo_client/ca_certs.pem:ro
```

Then check that `duo_client` accepts frict-server's certificate, from both
containers (`scripts/duo-tls-check.sh`; CI runs it against the e2e stack):

```bash
(
set -e
: "${authentik:?directory of the Authentik compose.yaml}" "${host:?API hostname}"
src=$(mktemp -d)
trap 'rm -rf "${src:?}"' EXIT
git clone -q --depth 1 https://github.com/frict-auth/frict-server "$src"
cd "$authentik"
for s in server worker; do "$src/scripts/duo-tls-check.sh" "$(docker compose ps -q "$s")" "https://$host"; done
)
```

Expect `PASS handshake ok, HTTP …` twice (any status). `FAIL tls`: the
mount is missing or wrong.

## 6. Duo stages (Authentik admin UI)

`TestEnrollThroughFrictServer` sets these up through the API; the UI path
is untested.

1. Flows and Stages → Stages → Create → **Duo Authenticator Setup Stage**,
   e.g. `frict-setup`: API hostname `frict.example.org`; client ID and
   client secret as the installer printed (`sudo cat
   /srv/frict/secrets/duo-client-secret` on the Frict host); admin
   integration key and secret blank.
2. Edit the authentication flow's **Authenticator Validation Stage** (e.g.
   `default-authentication-mfa-validation`): add **Duo** to the device
   classes, set *Not configured action* to **Force the user to configure an
   authenticator**, and select `frict-setup` as the configuration stage.

Users without a Frict device enroll at their next login.

## 7. App identities (Frict host)

frict-server refuses every Android enrollment until `FRICT_APP_SIGNING_CERTS`
lists the SHA-256 signing-certificate digests of the app build your users
install. [design.md](design.md#limits) shows how to read them from a phone.
Set them in `frict.env`, comma-separated (colons and case don't matter;
SHA-1 is refused). The startup log line `msg=attestation` counts them.

It refuses every iOS enrollment until `FRICT_IOS_APP_IDS` lists the App ID
of the iOS build, `TEAMID.bundleid` ([design.md](design.md#limits)),
comma-separated. The startup log line `msg="app attest"` lists them.

Then [restart](#2-configure-frict-host).

## 8. Enroll a phone

1. Install Frict on the phone and turn on its notifications.
2. Sign in to Authentik. The validation stage shows a QR code.
3. In Frict, choose how answers unlock, tap **Scan QR code** and scan it.
   Authentik continues the login.

An `attestation_rejected` line in frict-server's log with reason
`signing_cert` (Android) or `app_id` (iOS) means
[step 7](#7-app-identities-frict-host) is missing or names the wrong
build. Then send a [test push](operations.md#test-push).
