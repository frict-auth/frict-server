# Frict

Frict is a self-hosted push second factor: a server that implements the
enrollment-and-push subset of Duo's Auth API, plus apps for iOS and Android.
When someone signs in, their phone shows the request (username, IP address,
site) and they approve or deny it with their fingerprint, face or screen
lock. Firebase Cloud Messaging wakes the phone, carrying only random IDs.

Frict is designed as a stand-in for Duo's service behind
[Authentik](https://goauthentik.io)'s built-in Duo stage: set the stage's API
hostname and leave Authentik otherwise unchanged. It could in theory work with
other Duo Auth API clients, subject to some limitations; details are in
[Design and limits](https://github.com/frict-auth/frict-server/blob/main/docs/design.md#how-it-plugs-into-authentik).
Phones enroll with the Frict app
(not Duo Mobile) by scanning the QR code the client shows, and Linux password
logins (console, SSH and sudo) through Authentik's LDAP outpost and SSSD wait
for the same push. The name comes from the Greek φρυκτός (*phryktós*), a
signal fire or beacon.

Frict is approve-only: Authentik's Duo stage can't show a number to match, so
Frict caps and pauses pushes instead of preventing push fatigue. The store
builds of the apps (Google Play, TestFlight) get pushes only from servers run
by their publisher; on any other server, users open the app to approve. Free software
under the GNU GPL v3, with no support.
[Design and limits](https://github.com/frict-auth/frict-server/blob/main/docs/design.md).

This repository is the server. The apps are
[frict-android](https://github.com/frict-auth/frict-android) and
[frict-ios](https://github.com/frict-auth/frict-ios).

## Docs

- [docs/install.md](docs/install.md): install frict-server, point Authentik at it, enroll a phone.
- [docs/operations.md](docs/operations.md): deploys, backups, Authentik upgrades and alerts, test push, recovery.
- [docs/ldap.md](docs/ldap.md): Linux logins through Authentik's LDAP outpost and SSSD.
- [docs/design.md](docs/design.md): architecture, safeguards, limits.
- [docs/device-protocol.md](docs/device-protocol.md): the API between app and server.
- [docs/roadmap.md](docs/roadmap.md): proposals not yet built, such as a hosted multi-tenant server.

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

Duo is a trademark of Cisco Systems, Inc. Frict is not affiliated with or endorsed by Cisco or Duo.
