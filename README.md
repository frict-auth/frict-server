# Frict

Frict is a Duo-compatible push second factor for self-hosted
[Authentik](https://goauthentik.io), plus an Android app. When someone signs
in, their phone shows the request (username, IP address, site) and they
approve or deny it with their fingerprint or screen lock. Firebase Cloud
Messaging wakes the phone, carrying only random IDs.

frict-server speaks Duo's Auth API, so Authentik's built-in Duo stages point
at it instead of at Duo; Authentik itself is unchanged. Phones enroll by
scanning the QR code Authentik's Duo setup stage shows, and Linux password
logins (console, SSH and sudo) through Authentik's LDAP outpost and SSSD wait
for the same push. The name comes from the Greek φρυκτός (*phryktós*), a
signal fire or beacon.

Frict is approve-only: Authentik's Duo stage can't show a number to match, so
Frict caps and pauses pushes instead of preventing push fatigue. Android
only. The Play build of the app gets pushes only from servers run by its
publisher; on any other server, users open the app to approve. Free software
under the GNU GPL v3, with no support.
[Design and limits](https://github.com/frict-auth/frict-server/blob/main/docs/design.md).

This repository is the server. The phone app is
[frict-android](https://github.com/frict-auth/frict-android).

## Docs

- [docs/install.md](docs/install.md): install frict-server, point Authentik at it, enroll a phone.
- [docs/operations.md](docs/operations.md): deploys, backups, Authentik upgrades and alerts, test push, recovery.
- [docs/ldap.md](docs/ldap.md): Linux logins through Authentik's LDAP outpost and SSSD.
- [docs/design.md](docs/design.md): architecture, safeguards, limits.
- [docs/device-protocol.md](docs/device-protocol.md): the API between app and server.

## Build and test

Needs Go (version in `go.mod`), a C compiler for `-race`, and Docker.

```
go test -race ./...
go test -tags deploy ./deploy/test
e2e/run.sh
```

`deploy/test` builds, publishes and deploys against a registry and a Frict
host in containers. `e2e/run.sh` runs Authentik, frict-server, a fake phone,
the LDAP outpost and SSSD together. After changing `deploy/`, run
`deploy/make-install.sh`; `deploy/test` fails until then.

## Contributing

Issues are welcome. There is no promise of review or support, for issues
or pull requests.

## License

Frict is free, open-source software, licensed under the
[GNU GPL v3.0](LICENSE). It is provided as is, without warranty of any kind,
and without any promise of support. Suggestions and bug reports are welcome
as GitHub issues: <https://github.com/frict-auth/frict-server/issues>.
