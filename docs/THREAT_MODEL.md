# Thawr — Threat Model

Scope: Thawr v1 as described in `docs/ARCHITECTURE.md`. Reviewed with
each spec that touches an item below.

## Assets

| Asset | Where | Loss means |
|---|---|---|
| A1 Peer WireGuard private keys | `node.key` on each device; server memory briefly for static peers | Attacker can impersonate that peer on the data plane |
| A2 Server WireGuard private key | `data_dir/server.key` | Attacker can impersonate the hub; decrypt static-peer traffic |
| A3 Node secrets | `state.json` on devices; SHA-256 in DB | Attacker can read that peer's netmap (keys, IPs, endpoints) and change its endpoints |
| A4 Enrollment tokens | Shown once; SHA-256 in DB | Attacker can enrol a device as the token's owner with its tags |
| A5 User passwords | argon2id hashes in DB | Admin UI takeover |
| A6 Server TLS private key | `data_dir/tls/key.pem` | Control-channel interception if fingerprint pinning is bypassed |
| A7 Netmap (peer list, IPs, endpoints, public keys) | Server memory, DB, client cache; the `.thawr` resolvers answer from it and only to the extent the policy makes a peer visible to the asker | Network topology disclosure; endpoints reveal locations |
| A8 Policy file | User's git repo, server memory | Wrong policy grants or denies access |
| A9 Data-plane traffic | Between peers | Confidentiality and integrity of user data |
| A10 SQLite database | `data_dir/thawr.db` | All of A3–A8 hashes and metadata |
| A11 Backup archive | Wherever the operator keeps `thawr admin backup` output (written 0600) | Same as a copy of `data_dir`: A2, A6 and A10 together (T4) |

## Trust boundaries

```mermaid
flowchart LR
  subgraph TB1 [Server host, trusted]
    S[thawr server] --- DB[(thawr.db)]
    S --- SOCK[admin.sock]
  end
  subgraph TB2 [Each enrolled device, trusted for itself only]
    C[thawr client]
  end
  subgraph TB3 [Admin workstation]
    B[browser / admin CLI]
  end
  I((Internet, untrusted))
  C -- TLS pinned --> I --> S
  C <-- WireGuard --> I <-- WireGuard --> C2[other client]
  B -- TLS + session --> I --> S
  P[phone, static peer] -- WireGuard --> I --> S
```

1. Internet ↔ server: TLS with fingerprint pinning for clients; TLS with
   a browser-trusted or manually accepted certificate for admins.
2. Peer ↔ peer: WireGuard with keys distributed by the server.
3. Server process ↔ admin socket: filesystem permissions.
4. Client daemon ↔ local CLI: local socket permissions.
5. Server ↔ static peers: the server is a WireGuard endpoint and sees
   plaintext; the boundary is inside the server host.

## Attacker models and mitigations

### T1 Network attacker (on-path, off-path, malicious Wi-Fi, ISP)

Can observe, modify, inject and drop packets between any two parties.

| Threat | Mitigation |
|---|---|
| Read or modify data-plane traffic | WireGuard (ChaCha20-Poly1305, authenticated). Not our code |
| Read or modify control-channel traffic | TLS 1.3 minimum; clients pin the server certificate fingerprint delivered out of band in the join command |
| Impersonate the server to a new client at enrollment | Fingerprint is part of the join command; the client refuses a mismatch. If the admin omits the fingerprint the client prints it and requires `--accept-fingerprint` to continue (explicit TOFU) |
| Impersonate the server to an existing client | Pinned fingerprint in `state.json`; clients ask for the pinned certificate by name (`thawr-pinned.invalid`), so in `tls.mode: acme` the browser certificate and its renewals never replace it; the pinned certificate does not rotate (ten years), and rotating it would require the client to receive the new fingerprint through the still-valid old channel. A CA-issued certificate for the server's domain gains an attacker nothing against clients, which ignore CAs |
| Replay control messages | TLS; gRPC streams are stateful; enrollment tokens are single-use |
| Learn topology from traffic analysis | Out of scope (endpoints and packet sizes are visible; WireGuard does not hide them) |
| Denial of service by dropping packets | Out of scope beyond relay fallback |
| Abuse the relay as an open reflector | Relay requires node-secret authentication before forwarding and forwards only between mutually visible peers |
| Abuse STUN for amplification | STUN responses are no larger than requests; server rate limits per source IP |

### T2 Malicious peer (an enrolled device, or its user, acting against the network)

Holds a valid node key, node secret, and receives a netmap.

| Threat | Mitigation |
|---|---|
| Reach peers or ports the policy forbids | Key distribution only includes visible peers; receiver-side stateful filter enforces ports; hub-side filter for static peers. Default deny |
| Spoof another peer's overlay IP | WireGuard cryptokey routing drops packets whose source is not in the sender's AllowedIPs (`/32` and, with the IPv6 overlay, `/128` per peer). Filter matches on that verified source in both families |
| Reach a peer over IPv6 around the IPv4 policy | Filter and forward rules are compiled per address family from the same policy; a peer gets IPv6 rules and addresses only when both ends are IPv6 capable, and the overlay prefix is a ULA reachable only inside the tunnel (spec 015) |
| Learn keys, IPs, endpoints of peers it cannot reach | Netmap is per-peer and contains only visible peers |
| Enrol additional devices | Requires a token; members can create tokens only for themselves, admins for anyone. Token creation is audited in the server log with token id |
| Modify policy or other peers | Node secret grants only `Sync`, `ReportEndpoints`, `ReportPath`, `RotateKey`, `Leave` for its own peer. No admin API on the gRPC channel |
| Flood the relay | Per-peer rate limit and per-peer frame queue with drop on overflow; relay sessions counted per peer |
| Report false endpoints to redirect another peer's traffic | A peer can only report its own endpoints. A victim's WireGuard would fail the handshake against a wrong endpoint; traffic is never sent in clear |
| Lie about `kind` or tags at enrollment | Kind and tags come from the token, set by the admin, not from the client |

### T3 Stolen or lost device

Attacker has physical access to an enrolled laptop or phone.

| Threat | Mitigation |
|---|---|
| Use the device's identity | Admin deletes the peer (`thawr admin peer delete`); every client removes the key within 5 seconds of the next netmap; relay refuses the node secret; hub drops the static peer. Fast, centralised revocation is the primary control |
| Read `node.key` and `state.json` | Files are 0600 owned by root/SYSTEM. Full-disk encryption is the user's responsibility and is recommended in docs |
| Use a cached netmap after revocation | The cache contains public keys and IPs of visible peers only; those peers no longer accept the revoked key |
| Recover a used enrollment token from shell history | Tokens are single-use and expire (default 1 h); the join command is the only place the secret appears |
| Static peer (phone) config export | `.conf` contains the private key; admins are told to display the QR once and not save the file. Deleting the peer revokes it |

### T4 Compromised server

Attacker has root on the server host, a copy of `data_dir`, or a backup
archive (A11), which holds the same keys and database.

| Threat | Mitigation / residual risk |
|---|---|
| Decrypt peer-to-peer traffic | Not possible: the server never holds peer private keys or session keys for agent peers. Relay carries ciphertext. This is the main reason for the DERP-style relay over a hub-and-spoke design |
| Decrypt static-peer traffic | Possible: the hub terminates WireGuard for phones. Residual risk, documented in the QR export UI. Users needing end-to-end for phones must wait for a native client (non-goal v1) |
| Distribute malicious keys (insert an attacker peer as a "visible" peer, or swap a key) | Reduced (spec 011): every client pins the hub key and each peer's `(id, key)` under its name on first sight and holds a changed key out of the tunnel, DNS and the filter until the user runs `thawr client trust <name>`; the peer shows as `key changed` in status. Closed further by the network lock (spec 012): with it on, a client applies only peers whose record `(id, name, key)` carries an Ed25519 signature by a signer named in a lock record that the signers themselves signed; the lock key lives on a client device, never on the server. An inserted peer, a renamed one or a swapped key is held as `unsigned` until a person runs `thawr client lock sign <name>` on a signer, and the server cannot turn the lock off (a disabled record must be signed too) or roll it back (records carry a generation). A signer's own rotation is signed on the way, so it needs no `trust`. Only a device an admin owns may create the first record, so a member's device cannot make itself the sole signer. Residual: the first lock record a device sees is pinned on first contact (like the enrolment), so a device enrolled while the server is already hostile can be handed the attacker's record unless it was enrolled with `--lock-signer <lock public key>`, which makes it apply nothing until a record signed by that key arrives (the full key, never the 32-bit fingerprint); a signer who signs, or adds a signer, without comparing the fingerprint with the other device's own output vouches blindly; devices enrolled before the lock stay pinned-only until signed; the admin's own signing device is the new single point (add a second signer with `lock add-signer <name> <key>`) |
| Steer traffic through a router or exit node the owner never approved | The server decides which peer carries a prefix only among peers that advertised it and an admin approved; a route rides on the trust in that peer (pinned since spec 011, signed with the lock on), so a compromised server can point a prefix at an attacker peer only if that peer is accepted as a peer at all. A router forwards only prefixes it advertised itself, from its own state, so a route the server invents on an honest peer ends in a drop rule. Residual: the approval itself is the server's word, like visibility; a compromised server can withhold a route or move it between two legitimate routers of the same prefix (spec 013) |
| Steal node secrets | Only SHA-256 hashes are stored; the attacker cannot impersonate existing clients from the DB alone, but as the server they can serve them anything |
| Steal password hashes | argon2id (64 MiB, 3 iterations, 4 lanes) slows offline cracking; admins are told to use a password manager |
| Steal enrollment tokens | Hashed; unused tokens can be revoked by deleting `data_dir` and re-issuing |
| Read the metrics listener | `metrics.listen` is off by default and has no authentication when on. A scrape holds counts only (peers per kind and online, relay and STUN counters, failed logins, audit rows), never a name, address, key, fingerprint or token, which a test asserts; at most it tells an observer how big and how busy the network is (spec 014) |
| Steal a backup archive | The archive is a copy of `data_dir`: everything in this table applies to whoever holds it. It is written 0600, offered only on the admin socket (never over HTTPS, for any role), and not encrypted by Thawr, which implements no cryptography; operators store it like the server disk (encrypted volume, or encrypted by their backup tool). Restoring it on another host makes that host the server for every enrolled client once `public_addr` points there (spec 014) |
| Persist after cleanup | All state is in `data_dir`; rebuilding the server from a clean binary and a clean directory invalidates every node secret (clients must re-enrol). Peers' WireGuard keys can be kept |

### T5 Malicious or careless admin

Out of scope for enforcement; the design limits blast radius: admins see
public keys, not private keys; token secrets are shown once; every admin
action is logged at `info` and recorded in the `audit_log` table (spec
011: tokens, enrolments, static peers, renames, deletions, key
rotations, user creation, logins, policy reloads; spec 012: `lock.set`
and `peer.sign`, naming the signing peer and the fingerprints), each row naming the
actor (a user, the admin socket, or the peer acting for itself) and the
target (a peer, token or user id, or the policy file) with key
fingerprints instead of keys, kept for `audit.retention_days` and listed with `thawr admin audit`,
`GET /api/v1/audit` and the UI. The log lives in the same database as
everything else: an admin with shell access to the server can edit it,
so it reconstructs what happened through the API, not what root did.

### T6 Supply chain

| Threat | Mitigation |
|---|---|
| Malicious dependency | Short dependency list, all pure Go, pinned in `go.sum`; `govulncheck` in CI; new dependencies need an entry in the architecture table |
| Tampered release binary | Releases are built by CI from tags; checksums published; reproducible builds (`-trimpath`, fixed build info) are a Phase 1 CI goal |

### T7 Compromised or false relay node

A standalone relay node (spec 016) runs on a host of its own, usually a
smaller and less guarded one than the server. It is not a peer: it has
no WireGuard key, no overlay address and no place in the policy.

| Threat | Mitigation / residual risk |
|---|---|
| A relay host is taken over | It sees which keys exchange packets through it, how much, and from which addresses, as the server's relay does. It holds ciphertext, tickets valid only at itself and its own relay secret: no node secret, no peer key, no policy. It can drop or delay. It can forward a frame between two sessions that are not visible to each other, which the receiver's WireGuard device discards because it has no such peer. `thawr admin relay delete` removes it from every netmap within one generation |
| A relay secret is stolen | The thief can attach as that relay and see what it would see. The secret is in a 0600 file in a 0700 directory and opens nothing on the control service a device uses. The admin deletes the relay and registers it again |
| A ticket is read off a device | It admits its holder at one relay as that device until it expires (1 h by default) or the peer is deleted or rotates its key, and reaches only what that device may reach. It is no credential for the control plane, and a device never presents its node secret to a relay node. Expiry is checked when a session is admitted and does not end one that is open: a session opened with a stolen ticket lasts until the device is deleted or rotates its key, the relay is deleted, or the connection drops |
| A device is pointed at a false relay | The relay list and each relay's certificate fingerprint come from the server over the pinned connection; a server that lies about them could already withhold or invent peers (T4). The network lock is unaffected: a relay never sees plaintext and vouches for nothing |
| The server is unreachable for the relay | The relay cannot check a ticket by itself, so it admits nobody new (`503`, not a refusal) and closes every session after `--server-grace` (5 min by default, 0 at once). A server that returns finds the kept sessions closed too, since it would not update or revoke what it does not know. Fails closed |
| A local user stops or reads the relay | The local control socket is for its owner only on Unix (mode 0600, set before the socket can take a connection, whatever the umask) and for SYSTEM and Administrators on Windows; `relay status` and `relay down` need the same rights as the state directory |

## Security requirements derived from the model

These are checked by tests where possible.

1. No private key, node secret, token secret, or password ever appears
   in logs, error messages, or API responses after creation
   (`TestNoSecretsInLogs` runs the enrollment flow with a capturing
   `slog.Handler` and greps for the secrets).
2. A peer receives in its netmap exactly the set of visible peers
   (`TestNetMapVisibility`).
3. Peer deletion propagates to a connected client within 5 seconds
   (integration test).
4. The relay drops frames between non-visible peers and from
   unauthenticated connections (`TestRelayVisibility`).
5. Enrollment with a used, expired, or unknown token fails with one
   indistinguishable error (`TestEnrollTokenErrors`).
6. Login is rate limited: 10 failures per user per 15 minutes, then
   exponential delay (`TestLoginRateLimit`).
7. Every file the server or client writes that contains a secret is
   created with mode 0600 and the directory 0700
   (`TestSecretFileModes`).
8. All REST mutating endpoints require the CSRF header and reject
   requests without a session (`TestRESTAuth`).
9. Client refuses to connect to a server whose TLS fingerprint differs
   from the pinned one (`TestFingerprintPin`).
10. A netmap whose hub key or a known peer's key differs from the pinned
    one is applied without that peer, and the peer returns only after
    `trust` (`TestDaemonHoldsChangedKey`, `TestDaemonHoldsChangedHubKey`,
    `TestPinsRenameAndSubstitution`).
11. Every control-plane mutation leaves exactly one audit row inside its
    own transaction, without secrets or full keys, and a mutation whose
    row cannot be written does not happen (`TestAuditEveryMutation`,
    `TestAuditFailureRollsBack`).
12. With the network lock on, a peer without a valid signature by a
    current signer is held as `unsigned` and `trust` cannot release it;
    a lock record not signed by a key of the pinned set, or one whose
    generation does not increase, is refused and the pin kept; a server
    offering no record does not turn the lock off; the server accepts
    a record or a signature only from a signer the current record names
    (`TestPinsHoldUnsigned`, `TestPinsUpdateLock`,
    `TestDaemonNetworkLock`, `TestLockSetAcceptsOnlySignedSuccessors`,
    `TestSignPeerRequiresSigner`, `TestLockRPCs`).

13. A client installs a route only for a prefix its netmap carries on
    a peer it applied (held peers contribute none), and a router
    forwards only prefixes it advertised itself, whatever the netmap
    says (tests: `TestDaemonRoutes`,
    `TestFilterSetForServesOnlyAdvertised`, `TestCompileForwardRules`).
14. The IPv6 overlay enforces the same policy as IPv4: every source
    gets a rule per address family, an incapable peer receives the
    pre-015 netmap unchanged, and a router masquerades IPv6 only for
    the overlay's `/64` (tests: `TestNetMapIPv6`, `TestFilterSetForIPv6`,
    `TestUserspaceFilterIPv6`, `TestHubIPv6`).
15. A relay node lets in nobody without the server's yes to a ticket,
    answers every wrong credential alike before a frame is read,
    forwards only between the keys the server named, ends a revoked
    device's sessions, and without the server admits nobody and closes
    every session after the grace period (tests: `TestTicketAuth`,
    `TestRemoteVisibility`, `TestServerGrace`, `TestNodeWithServer`,
    `TestAttachRevokeOnDelete`).

## Explicitly out of scope for v1

- Traffic analysis resistance, metadata hiding, cover traffic.
- Full protection against a compromised server distributing malicious
  keys before the network lock is enabled: pinning (spec 011) holds
  swapped keys but trusts first contact; the lock (spec 012) closes
  that once a signer signs each device, and still trusts the first
  lock record a device sees.
- Hardware-backed keys, TPM attestation, device posture.
- End-to-end encryption for static (mobile) peers.
- Multi-tenant isolation on one server.
- DoS resistance beyond basic rate limits.
- Physical security of the server host and disk encryption.
- Security of the host firewall outside the `thawr0` interface.
