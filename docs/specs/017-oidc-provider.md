# Spec 017 — OIDC provider

Sprint 9. Depends on: 002 (local users, admin UI login, sessions and
CSRF), 006 (policy groups), 011 (audit log), 014 (metrics). Packages:
`internal/config` (`auth.oidc`), `internal/store` (migration 0010,
`oidc_identities`, `oidc_groups`), `internal/control` (the
`IdentityProvider` interface of ADR 0006, subject-to-user mapping,
group sync, `oidc:` group members in the policy compiler),
`internal/control/oidc` (new: the discovery-based provider on
`github.com/coreos/go-oidc/v3` and `golang.org/x/oauth2`),
`internal/api` (login and callback routes), `internal/server`
(wiring), `cmd/thawr` (`admin user` columns and `link`), `web/`.

## Goal

A person logs in to the admin UI with the organisation's identity
provider (Keycloak, Entra ID, Google Workspace, Authentik, Dex, …)
instead of a Thawr password, and the provider's groups can be named in
the policy file. The server never needs the provider to start, to run,
to enrol a device or to answer a client: if the provider is down, only
the button that leads to it fails, and local users log in as before.

## User story

As the admin of a team that already has Keycloak, I add the issuer,
a client id and a client secret file to the server config and restart.
The login page now shows "Sign in with Keycloak" above the password
form. Alice clicks it, logs in at Keycloak, and lands in the admin UI
as the member `alice`, created on the spot. Our policy says
`devs: [bob, "oidc:engineering"]`, so Alice's laptop, enrolled later
with a token she made herself, can reach what the developers reach. On
the day Keycloak is down, I still log in with my local password.

## Fixed by ADR 0006, unchanged here

- OIDC is optional and pluggable. It never gates enrolment, the
  client, the netmap, the policy or a restart. Nothing in the gRPC
  `Control` service, the relay or the client changes.
- The provider sits behind `control.IdentityProvider` and maps an
  external subject to a local user. The policy engine still sees only
  users, groups and tags.
- Local users and the admin socket always work. A server can be built
  and run with the cable unplugged; with `auth.oidc` configured it
  starts without contacting the provider at all, so an unreachable
  provider changes nothing until someone presses the button, which
  then fails with a page saying so and a `warn` log line.

## Configuration

```yaml
auth:
  oidc:
    issuer: https://sso.example.com/realms/acme   # required to enable
    client_id: thawr                               # required
    client_secret_file: /etc/thawr/oidc-secret     # or $THAWR_OIDC_CLIENT_SECRET; 0600
    name: Keycloak             # button label: "Sign in with Keycloak"; default "SSO"
    redirect_url: ""           # default https://<public_addr>[:port]/oidc/callback
    scopes: [openid, profile, email]   # openid is always added
    username_claim: preferred_username # falls back to email's local part, then refuses
    groups_claim: groups               # empty disables group sync
    allowed_groups: []                 # non-empty: only members may log in
    admin_groups: []                   # members get role admin, everyone else member
    create_users: true                 # false: only pre-linked users may log in
    ca_file: ""                        # extra roots for a provider with a private CA
```

- `auth.oidc` absent or `issuer` empty: OIDC is off, nothing changes,
  `/oidc/*` answers 404.
- Validation on load (spec 001 style, reject, never sanitize):
  `issuer` must be `https` (a `http://127.0.0.1` or `http://localhost`
  issuer is accepted for tests and logged as a warning), `client_id`
  non-empty, exactly one of `client_secret_file` and the environment
  variable, the file 0600 or stricter on Unix, `redirect_url` `https`
  if set and with the path `/oidc/callback` exactly (only scheme, host
  and port may differ, for a reverse proxy in front of the server; a
  path prefix is not supported, because the state cookie is scoped to
  `/oidc/`), claims non-empty except `groups_claim`, group names
  without whitespace. An empty `groups_claim` together with a non-empty
  `allowed_groups` or `admin_groups` is refused: without a claim there
  are no groups to test, and the lists would refuse every login or
  demote every admin. `thawr server --check` runs the same checks and does not
  contact the provider.
- The secret is read once at start and never logged, echoed by
  `--check`, written into a backup archive (spec 014: `config/` copies
  the YAML, which only holds the path) or shown in the UI.
- `auth.oidc` changes take effect on restart only; the policy reload of
  spec 006 does not touch it.

## Login flow

Authorization code flow with PKCE (S256), as a confidential client.

1. The login page (`GET /api/v1/auth/methods`, no auth) learns
   `{"local": true, "oidc": {"name": "Keycloak"}}` and shows the button.
2. `GET /oidc/login` creates a login attempt: `state` (32 random
   bytes), `nonce` (32 random bytes) and a PKCE verifier, kept in a
   server-side table for 10 minutes and at most 1 000 entries (the
   oldest goes first). Two limits keep one client from emptying the
   table of other people's attempts, both keyed by the client address
   the listener sees (behind a reverse proxy that is the proxy's, so
   the limits then apply to everyone together, which the docs say):
   a token bucket of 10 starts per minute per address, taken and
   counted in the same locked step, so concurrent starts cannot slip
   past it, and at most 10 pending attempts per address, a further
   start replacing that address's own oldest. Filling an empty table
   thus takes 100 addresses; once it is full, any start from a new
   address evicts the oldest attempt, whoever made it, and clients
   behind one proxy share one address's ten. That is accepted: an evicted attempt
   only means its callback fails and that person starts again. It sets the cookie `thawr_oidc` (the state;
   `HttpOnly`, `Secure`, `SameSite=Lax`, `Path=/oidc/`, 10 min) and
   redirects (302) to the provider's authorization endpoint with
   `response_type=code`, `client_id`, `redirect_uri`, `scope`, `state`,
   `nonce`, `code_challenge`, `code_challenge_method=S256`.
   The discovery document is fetched here on first use and cached for
   1 h; if the provider cannot be reached within 10 s the request
   answers a page saying so, with a link back to the password form.
3. `GET /oidc/callback?code&state`: the attempt is looked up by
   `state`, must match the cookie (constant-time) and is deleted
   whatever happens next (one use). `error=` from the provider is shown
   as text, not followed. The code is exchanged with the verifier at
   the token endpoint (10 s timeout). The ID token is verified with
   go-oidc against the discovery keys: signature (RS256, ES256 and
   EdDSA; `none` and HMAC refused), `iss`, `aud` containing
   `client_id`, `azp` when present, `exp`, `iat` no more than 5 min in
   the future, `nonce`, and `sub` a non-empty string (checked by Thawr,
   since go-oidc does not); a token failing any check is refused
   before any lookup. Claims come from the ID token; the
   userinfo endpoint is not called.
4. Mapping (below) yields a local user or a refusal. On success a
   session is created exactly as for a password login (`Sessions`,
   12 h, its own CSRF token), the session cookie is set and the
   browser is redirected (303) to `/`. The UI then reads `/api/v1/me`
   as today.

Every failure ends on a page with one plain sentence and a link to the
login page; details go to the log at `warn` with the issuer and, where
known, the subject, never a token, code or claim set.

Sessions stay in memory and are not tied to the provider's session:
logging out of Thawr does not log out of the provider, and a user
disabled in the provider keeps a Thawr session until it expires or an
admin disables the local user (`thawr admin user disable <name>`,
new in this spec), which ends it at the next request as the session
check already does for a disabled user.

## Mapping a subject to a user

The pair `(issuer, sub)` is the identity; names and e-mail addresses
are never used to find a user, because they can be changed at the
provider.

- **Known pair**: the linked user logs in, unless it is disabled
  (refused). Its name never changes after creation.
- **Unknown pair, `create_users: true`**: the user name comes from
  `username_claim` (default `preferred_username`), else the local part
  of a verified `email` (`email_verified: true`). It is lowered, `.`
  and `_` become `-` (a documented rule, so `alice.smith` is
  `alice-smith`), and it must then pass the user-name rule of spec 002
  (1–63 lowercase letters, digits or hyphens); a name that does not is
  refused, not shortened or rewritten further. If a user of that name exists already, the
  login is refused ("a local user named alice exists; an admin can
  link it"): taking over an existing account by naming oneself after
  it is the attack this rule prevents. Otherwise a user is created with
  role `member` (or `admin`, below), no password (the hash column holds
  a marker no password matches; `Authenticate` treats such a user as a
  wrong password, at the same cost), and linked to the pair.
- **Unknown pair, `create_users: false`**: refused, unless an admin
  linked it first.
- **Linking**: `thawr admin user link <name> --oidc-subject <sub>`
  (issuer from the config) links an existing user; `thawr admin user
  unlink <name>` removes the link and the user's stored groups (which
  recompiles the policy, below). It leaves the role and any password
  as they are: `admin user role <name> member` and `admin user
  disable <name>` change those. A user can have one link per issuer;
  a pair belongs to one user. A linked local user keeps its password,
  if it had one.
- **Allowed groups**: with `allowed_groups` set, the token's groups
  must contain one of them, or the login is refused, also for a known
  pair. A refused login of a known pair whose token passed every check
  still clears the user's stored groups and, with `admin_groups` set,
  applies the role from the token's groups (the last-admin rule
  holds), so leaving the allowed group takes away the `oidc:` access
  at the next attempt. A token that failed a check changes nothing.
- **Role**: with `admin_groups` set, every login sets the role from the
  groups (`admin` if any matches, else `member`), so removing someone
  from the group at the provider demotes them at their next login. With
  `admin_groups` empty the role is never touched by a login, and
  admins are made with `thawr admin user` as today. The last enabled
  admin is never demoted by a login (the login proceeds as `admin` and
  a warning is logged), so an IdP change cannot lock everyone out.

## Groups in the policy

- With `groups_claim` set, each successful login stores the user's
  groups from that claim (a list of strings; a single string is one
  group; anything else is no groups) in `oidc_groups`, replacing the
  previous set. Up to 256 groups of up to 128 bytes are kept; beyond
  that the login is refused rather than silently cut.
- A policy group may list `oidc:<group>` next to user names:

  ```yaml
  groups:
    devs: [bob, "oidc:engineering"]
  ```

  The compiler expands it to every enabled user whose stored groups
  contain `<group>`, from any issuer (there is one). An `oidc:` member
  is valid when OIDC is off and matches nobody; `admin policy check`
  says so as a warning, not an error, so one policy file works on
  servers with and without a provider.
- A change in a user's stored groups, `admin user disable | enable`
  and `admin user unlink` recompile the policy and move the netmap
  generation, as adding a user to a group in the file does. The
  expansion reads only enabled users, so a disabled user's `oidc:`
  access ends within one generation.
- Stored membership is what the provider said at the user's last
  login whose token passed every check: the token's groups after a
  successful login, and no groups after one refused by
  `allowed_groups`. It is not refreshed in the background (the server
  never calls the provider on its own), and an attempt whose token
  fails a check changes nothing. So a person removed from a group, or
  from the provider altogether, keeps the group's access until their
  next login with a valid token or until an admin acts:
  `thawr admin user groups clear <name>` removes the groups, `admin
  user disable <name>` ends what the user's identity grants (see
  Admin, below). Someone removed from the
  provider never logs in again, so for them only the admin ends it.
  This is documented next to the example and in the threat model.
- Devices are owned by users as before; the `src` of a rule matches a
  device through its owner, so the groups reach devices the user
  enrolled.

## Store

Migration 0010:

```sql
CREATE TABLE oidc_identities (
    issuer     TEXT NOT NULL,
    subject    TEXT NOT NULL,
    user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    last_login TEXT,
    PRIMARY KEY (issuer, subject),
    UNIQUE (user_id, issuer)
);
CREATE TABLE oidc_groups (
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name    TEXT NOT NULL,
    PRIMARY KEY (user_id, name)
);
CREATE INDEX oidc_groups_name ON oidc_groups(name);
```

A backup (spec 014) carries both tables with the database; a restore
on a server without `auth.oidc` keeps them and ignores them.

## Admin, audit, metrics

- `thawr admin user list` gains a `LOGIN` column: `password`, `oidc`
  or `password+oidc`. New: `admin user show <name>` (role, state,
  login methods, the subject and the stored groups) and `admin user
  disable | enable <name>` (audit `user.disable`, `user.enable`; the
  last enabled admin cannot be disabled). Disabling a user ends their
  sessions at the next request, refuses their password and OIDC
  logins, deletes their unused enrolment tokens, and isolates their
  devices: within one netmap generation the policy compiler lets no
  rule match a device whose owner is disabled, as source or
  destination, whatever the selector (`*`, CIDR, routes, `internet`,
  `tag:` and `peer:` included), so those devices see no peers and no
  peer sees them. They stay registered; `thawr admin peer delete`
  removes them, and an unowned device (a server addressed by tags) is
  never affected. Token creation (`Tokens.Create`) checks the
  owner's state and inserts the token in one store transaction; the
  disable sets the flag and deletes the user's unused tokens in
  another. SQLite serializes the two writes: if creation commits
  first, the disable deletes the new token, and if the disable
  commits first, creation finds the owner disabled and fails;
  enrolment (`Enroll`) refuses a token whose owner is disabled with
  the same message as an unknown token. Enabling restores the policy
  matches, not the deleted tokens. `admin user role <name>
  admin|member` (audit `user.role`; the last enabled admin cannot be
  demoted) and `admin user groups clear <name>`, with matching
  admin-only REST routes under `/api/v1/users/{id}`. `GET
  /api/v1/users` adds `"oidc": {"subject": ..., "groups": [...]}`,
  for admins only as the route already is.
- Audit (spec 011): `login.ok` and `login.failed` gain
  `"method": "password"|"oidc"` in their detail; `user.create` from a
  first login carries `"method": "oidc"`; `user.link` and
  `user.unlink` are new actions. Neither a token nor a claim set is
  stored; the subject is.
- Metrics (spec 014): `thawr_oidc_logins_total{result="ok|refused|error"}`;
  the existing `thawr_login_failures_total` keeps counting password
  failures only.
- The log line `oidc provider configured` at start names the issuer
  and the client id (no request is made then); `oidc discovery
  failed`, logged when a login finds the provider unreachable, names
  the issuer and the error, at most once a minute.

## Admin UI

- The login page shows the button above the password form when
  `/api/v1/auth/methods` lists OIDC. The password form stays.
- The users table shows the login column and, for an OIDC user, the
  stored groups.
- Nothing else in the UI changes; CSRF handling is the same for both
  kinds of session.

## Threat model

Rows to add to `docs/THREAT_MODEL.md` with the implementation; no
existing row gets weaker.

| Threat | Answer |
|---|---|
| The identity provider is compromised or lies | It can log anyone in to the admin UI as any user it is linked to, and as a new member; with `admin_groups` set, as an admin. That is the trust an admin places in it by configuring it. A member it logs in can create an enrolment token for themselves (spec 002) and enrol a device, which then reaches what the policy grants that member and their groups, `oidc:` groups the provider's claim chose included, unless the network lock (spec 012) is on and holds the device as unsigned. The provider cannot sign under the network lock or read a key. Leaving `admin_groups` empty keeps admin rights local, and `create_users: false` stops it from making new members |
| Someone names themselves after an existing user at the provider | Users are found by `(issuer, sub)` only; a first login whose name is taken is refused, never linked |
| A stolen authorization code or a replayed callback | PKCE with a server-held verifier, a one-use `state` bound to the browser by a cookie, and the ID token's `nonce`; a code without the verifier is worthless |
| An ID token from another client or issuer | `iss`, `aud`, `azp`, `exp` and the signature against the issuer's keys are checked; `alg: none` and HMAC are refused |
| The provider is down | Only the OIDC button fails. Local logins, the admin socket, enrolment and the data plane do not depend on it |
| A person is removed at the provider | They cannot start a new OIDC login. Their current Thawr session lasts until it expires (12 h), their stored `oidc:` groups until an admin clears them, and a linked local password keeps working. `thawr admin user disable <name>` ends all three and more: the session and the password at the next request, and within one netmap generation every grant of the user's devices, whatever the rule (the last enabled admin cannot be disabled). `admin user groups clear <name>` and `admin user unlink <name>` end only the group access (unlink also removes the link); both leave the role, the session and any password as they are. Stated in the docs |
| Someone floods `/oidc/login` | 10 starts per minute and 10 pending attempts per client address, checked and counted in one step; filling an empty table takes 100 addresses, after which one new address evicts the oldest attempt; an evicted person only starts the login again (accepted). Behind a reverse proxy the limits are shared by all. Nothing is created before a valid callback |
| The client secret leaks | It lets the holder act as Thawr towards the provider, not log in to Thawr; it is read from a 0600 file or the environment and never logged or backed up |

## Acceptance criteria

- [ ] A server with `auth.oidc` and no route to the issuer starts
      without contacting it and serves clients and local logins; the
      first OIDC login then fails with the "provider unreachable"
      page and one `warn` line.
- [ ] Against a fake provider, a first login creates a member linked
      to `(issuer, sub)`, sets a session and lands on `/`; a second
      login after renaming the user at the provider reaches the same
      user.
- [ ] A first login whose name belongs to an existing local user is
      refused; after `admin user link` it logs in as that user.
- [ ] A callback with a wrong or reused `state`, without the cookie,
      with a wrong `nonce`, an expired token, another audience, or an
      `alg: none` token is refused and creates no session.
- [ ] `allowed_groups` refuses a user outside them; `admin_groups`
      grants and revokes `admin` at login, except for the last admin.
- [ ] A user created by OIDC cannot log in with any password.
- [ ] `admin user disable` isolates the user's devices within one
      netmap generation, even under `src: ["*"]` and `tag:` rules,
      deletes the user's unused enrolment tokens, makes token creation
      for them fail and enrolment with an older token of theirs fail;
      `enable` gives the policy matches back; unowned devices are
      untouched; `unlink` clears the stored groups.
- [ ] Eleven concurrent starts of `/oidc/login` from one address
      admit ten, and an address never holds more than ten pending
      attempts.
- [ ] A token without `sub`, or with an empty one, is refused.
- [ ] `groups: {devs: ["oidc:eng"]}` gives a user's devices the access
      of `devs` after a login with `eng`, and takes it away after a
      login without it, each within one netmap generation.
- [ ] No log line, audit row, metric or backup contains a token, a
      code, the client secret or a claim set.

## Test cases

- `internal/config`: `TestOIDCConfig` (table: required keys, https,
  secret sources, file mode, the callback path, group lists without
  a claim).
- `internal/store`: `TestMigration0010`, `TestOIDCIdentities`
  (one link per issuer and user), `TestOIDCGroupsReplace`.
- `internal/control`: `TestOIDCMapKnownSubject`,
  `TestOIDCMapRefusesTakenName`, `TestOIDCCreateUsersOff`,
  `TestOIDCAllowedGroups`, `TestOIDCAdminGroupsKeepLastAdmin`,
  `TestPasswordlessUserCannotLogin`, `TestPolicyOIDCGroupMembers`,
  `TestOIDCGroupChangeBumpsGeneration`, `TestOIDCDisableBumpsGeneration`,
  `TestDisableUserDeletesUnusedTokens`, `TestPolicyIsolatesDisabledOwner`,
  `TestTokenCreateRefusesDisabledOwner`, `TestEnrollRefusesDisabledOwnerToken`,
  `TestOIDCRefusedLoginClearsGroups`, `TestOIDCUnlinkClearsGroups`.
- `internal/control/oidc`: against an `httptest` provider with keys
  generated in the test: `TestDiscoveryLazy`, `TestVerifyIDToken`
  (table of bad tokens), `TestPKCE`.
- `internal/api`: `TestOIDCLoginRedirect`, `TestOIDCCallbackState`,
  `TestOIDCCallbackCreatesSession`, `TestAuthMethods`,
  `TestOIDCRoutesOffWithoutConfig`, `TestOIDCLoginRateLimited` (concurrent
  starts, pending attempts per address).
- `internal/server`: `TestServerStartsWithUnreachableIssuer`.

## Delivery

One story each, in this order (sprint 9 of `docs/roadmap/sprints.md`):

1. S9-2 — config, migration 0010, `control.IdentityProvider`, the
   go-oidc provider and the fake for tests, mapping and group storage;
   nothing reachable from the UI yet.
2. S9-3 — REST routes, the login button, `admin user link | unlink |
   show | disable | enable | role`, the users column, audit and
   metrics.
3. S9-4 — `oidc:` members in policy groups, the generation bump, the
   `admin policy check` warning, `admin user groups clear`.
4. S9-5 — README "Identity" paragraph, ARCHITECTURE §3, the threat
   model rows, the manual checklist against a test realm in
   `docs/TESTING.md`, CHANGELOG.

## Out of scope

- OIDC for devices: enrolment, `client up` and agents keep using
  tokens (spec 018 brings tokens for workloads).
- More than one provider at a time, SAML, LDAP, SCIM provisioning and
  background group sync.
- Back-channel or front-channel logout and refresh tokens; a session
  ends after 12 h or at logout, as for a password login.
- Changing a user's name from the provider after creation.
