# Roadmap

Proposals that are not built. Nothing here describes current behaviour; for
that, see [design.md](design.md).

## Hosted, multi-tenant frict-server

**Why.** The store builds of the apps (Play and TestFlight) only receive
pushes from servers holding the publisher's Firebase key. An Authentik admin
who runs their own frict-server gets push only with their own app builds. A
hosted frict-server run by the publisher would give other Authentik instances
working push with the store apps.

**Shape.** Invite-only. The publisher issues one Duo client ID and secret per
tenant (one Authentik instance). The tenant's admin puts that pair and the
hosted API hostname into Authentik's Duo stage, plus the CA bundle mount every
Frict deployment already needs ([install.md](install.md)). An existing
single-instance demo becomes one tenant.

**Server changes.**

- **Tenants instead of one key pair.** Today frict-server accepts exactly one
  client ID and secret (`FRICT_CLIENT_ID`, `FRICT_CLIENT_SECRET_FILE`). These
  become a table of tenants keyed by client ID, which Authentik already sends
  in clear in every signed request. The secret cannot be hashed: verifying the
  Duo signature needs it in plain form.
- **Tenant-scoped data.** Users, devices, challenges, safeguard counters and
  login records belong to one tenant. No call signed with one tenant's key can
  read, push to or answer another tenant's user IDs.
- **Existing installs unchanged.** A migration puts existing rows in a
  `default` tenant built from the current config, so self-hosters see no
  difference.
- **Phones unchanged.** User IDs are already random 128-bit values chosen by
  the server, so a user ID identifies its tenant. The device protocol needs
  nothing new.
- **Per-tenant limits.** Safeguards keep their global defaults, with optional
  per-tenant overrides. Rate limits per tenant and per client IP are new;
  frict-server has none today.
- **Security log** names the tenant.
- **Admin command** on the server, run over SSH: add, list, revoke and rotate
  a tenant's key pair. Revoking takes effect on the next request.

**Hardest tests.**

- A request signed by tenant A for a user of tenant B gets `40002` and sends
  no push; likewise for enrollment and the device endpoints.
- A revoked key is refused, including replays within the 5-minute clock skew.
- An unknown client ID and a bad signature are indistinguishable, by response
  and by timing.
- Revoking one tenant leaves every other tenant untouched.

**Operations.** One server is a single point of failure for every tenant, so
the service is best effort with no availability promise. All tenants share one
Firebase project and its quotas. Backups hold every tenant's data in one file
and need encryption, off-host copies and defined retention.

**Privacy.** The hosted service needs its own privacy policy, separate from
the apps' policy. It names the publisher as operator, each tenant's admin as
responsible for their users, what the server stores and for how long, what
Google and Apple receive, and how deletion works.

**Open questions.**

1. Where tenant secrets live: one owner-read-only file per tenant, as today's single
   secret, or in the database.
2. Revoking: block only, or also delete the tenant's data, and after how long.
   Rotating: immediate, or a grace period while the tenant updates Authentik.
3. Tenant name: a display label, with the client ID as the real identifier.
4. One shared API hostname for every tenant.
5. Who controls each tenant's data: the tenant's admin, with the publisher as
   processor.
6. Per-tenant caps on push volume against the shared Firebase project.

**Rough size.** About six PRs: tenant registry and multi-key verification;
schema and tenant-scoped queries; admin command; per-tenant limits and
logging; an isolation test suite; deployment, backups and onboarding docs.
