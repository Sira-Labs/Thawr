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
  and run with the cable unplugged; with `auth.oidc` configured and the
  provider unreachable it starts the same way and logs one warning.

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
  if set, claims non-empty except `groups_claim`, group names without
  whitespace. `thawr server --check` runs the same checks and does not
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
   oldest goes first). It sets the cookie `thawr_oidc` (the state;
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
   the future, and `nonce`. Claims come from the ID token; the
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
  unlink <name>` removes the link. A user can have one link per
  issuer; a pair belongs to one user. A linked local user keeps its
  password, if it had one.
- **Allowed groups**: with `allowed_groups` set, the token's groups
  must contain one of them, or the login is refused, also for a known
  pair.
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
- A change in a user's stored groups recompiles the policy and moves
  the netmap generation, as adding a user to a group in the file does.
- Membership is what the provider said at the user's last login. It is
  not refreshed in the background (the server never calls the
  provider on its own), so a person removed from a group at the
  provider keeps the group's access until their next login or until an
  admin removes it with `thawr admin user groups clear <name>`. This
  is documented next to the example and in the threat model.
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
  last enabled admin cannot be disabled), with the matching admin-only
  REST routes `GET /api/v1/users/{id}` and `POST
  /api/v1/users/{id}/disable|enable`. REST `GET /api/v1/users` adds `"oidc": {"subject": ...,
  "groups": [...]}` for admins only.
- Audit (spec 011): `login.ok` and `login.failed` gain
  `"method": "password"|"oidc"` in their detail; `user.create` from a
  first login carries `"method": "oidc"`; `user.link` and
  `user.unlink` are new actions. Neither a token nor a claim set is
  stored; the subject is.
- Metrics (spec 014): `thawr_oidc_logins_total{result="ok|refused|error"}`;
  the existing `thawr_login_failures_total` keeps counting password
  failures only.
- The log line `oidc provider configured` at start names the issuer
  and the client id; `oidc discovery failed` names the issuer and the
  error, at most once a minute.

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
| The identity provider is compromised or lies | It can log anyone in to the admin UI as any user it is linked to, and as a new member; with `admin_groups` set, as an admin. That is the trust an admin places in it by configuring it. It cannot enrol a device without a token, sign under the network lock (spec 012) or read a key. Leaving `admin_groups` empty keeps admin rights local |
| Someone names themselves after an existing user at the provider | Users are found by `(issuer, sub)` only; a first login whose name is taken is refused, never linked |
| A stolen authorization code or a replayed callback | PKCE with a server-held verifier, a one-use `state` bound to the browser by a cookie, and the ID token's `nonce`; a code without the verifier is worthless |
| An ID token from another client or issuer | `iss`, `aud`, `azp`, `exp` and the signature against the issuer's keys are checked; `alg: none` and HMAC are refused |
| The provider is down | Only the OIDC button fails. Local logins, the admin socket, enrolment and the data plane do not depend on it |
| A person is removed at the provider | Their Thawr session lasts until it expires (12 h) and their stored groups until their next login; an admin disables the user or clears the groups to cut it short. Stated in the docs |
| The client secret leaks | It lets the holder act as Thawr towards the provider, not log in to Thawr; it is read from a 0600 file or the environment and never logged or backed up |

## Acceptance criteria

- [ ] A server with `auth.oidc` and no route to the issuer starts,
      serves clients and local logins, and logs one warning.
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
- [ ] `groups: {devs: ["oidc:eng"]}` gives a user's devices the access
      of `devs` after a login with `eng`, and takes it away after a
      login without it, each within one netmap generation.
- [ ] No log line, audit row, metric or backup contains a token, a
      code, the client secret or a claim set.

## Test cases

- `internal/config`: `TestOIDCConfig` (table: required keys, https,
  secret sources, file mode).
- `internal/store`: `TestMigration0010`, `TestOIDCIdentities`
  (one link per issuer and user), `TestOIDCGroupsReplace`.
- `internal/control`: `TestOIDCMapKnownSubject`,
  `TestOIDCMapRefusesTakenName`, `TestOIDCCreateUsersOff`,
  `TestOIDCAllowedGroups`, `TestOIDCAdminGroupsKeepLastAdmin`,
  `TestPasswordlessUserCannotLogin`, `TestPolicyOIDCGroupMembers`,
  `TestOIDCGroupChangeBumpsGeneration`.
- `internal/control/oidc`: against an `httptest` provider with keys
  generated in the test: `TestDiscoveryLazy`, `TestVerifyIDToken`
  (table of bad tokens), `TestPKCE`.
- `internal/api`: `TestOIDCLoginRedirect`, `TestOIDCCallbackState`,
  `TestOIDCCallbackCreatesSession`, `TestAuthMethods`,
  `TestOIDCRoutesOffWithoutConfig`.
- `internal/server`: `TestServerStartsWithUnreachableIssuer`.

## Delivery

One story each, in this order (sprint 9 of `docs/roadmap/sprints.md`):

1. S9-2 — config, migration 0010, `control.IdentityProvider`, the
   go-oidc provider and the fake for tests, mapping and group storage;
   nothing reachable from the UI yet.
2. S9-3 — REST routes, the login button, `admin user link | unlink |
   show | disable | enable`, the users column, audit and metrics.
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
