# Testing

## Automated

| Command | What runs | Where |
|---|---|---|
| `make test` | Unit tests with the race detector, fake WireGuard device, in-process gRPC/TLS | Every OS, CI matrix |
| `make lint` | gofmt, go vet, golangci-lint | Linux, CI |
| `make integration` | Network-namespace tests in `tests/`: server boot, two-client enrollment, encrypted ping, NAT traversal (restricted/restricted, full-cone/symmetric, symmetric/symmetric, same LAN; needs `nft`), relay over symmetric NATs, relay-to-direct upgrade (needs `conntrack`), relay throughput (needs `iperf3`), policy enforcement end to end (needs `nc`), a phone joining via `wg-quick` through the hub and the policy it is subject to (needs `wg-quick`, `nc`), the nftables ruleset listing (`internal/wg`, needs `nft`), server and client installed as systemd services with the real binary (skips unless systemd is PID 1 and no thawr service exists), `<name>.thawr` resolution through each client's resolver and through the hub from the phone (needs `wg-quick`; clients run with `--dns serve` so the host's resolver files are never touched), a rotated key held on the other client until `client trust` and the rotation in `admin audit`, the network lock end to end (`lock init` on one client, a third client held as `unsigned` on both until `lock sign`, an unsigned rotation held and a signed one applied without `trust`, `admin lock`, the SIGNED column, `lock.set` and `peer.sign` in the audit log, `lock disable`) | Linux, root, iproute2, nftables; CI job `integration` |
| `make release-verify` | Builds two targets twice and compares the archives; CI runs it on every push and before every release | Linux |

The integration tests use the real binary and the WireGuard adapter that
`wg.Open` selects on the host: the kernel module when it loads, else
`wireguard-go` on a TUN device. Run them on a Linux VM with:

```
sudo make integration
```

CI runs them with the nftables tests of `internal/wg` in the
`integration` job on GitHub's Ubuntu runner, which has the WireGuard
module, IPv6 and systemd; the job's log lists any test that skipped.
The phone tests write their config to `/etc/wireguard/thit<n>.conf`
for `wg-quick` and remove it afterwards: Ubuntu 26.04 confines
`wg-quick` to that directory.

## Manual checklist for the WireGuard adapters

Run once per adapter when the adapter code changes. Record the result
in the pull request.

### Linux, kernel module (`backend=kernel`)

1. `modprobe wireguard`, then `thawr client up ...` as root.
2. `ip link show thawr0` exists, `ip addr` shows `100.64.x.y/10`.
3. `wg show thawr0` lists the hub and the visible peers with the same
   public keys as `thawr client status`.
4. `thawr client down` removes the interface.

### Linux, userspace (`backend=userspace`)

1. `rmmod wireguard` (or a host without the module) and repeat the steps
   above; `thawr client status` reports `"backend":"userspace"`.

### macOS (`utun`)

1. `sudo thawr client up ...` (the interface defaults to `utun` on macOS); the log shows the
   assigned `utunN`.
2. `ifconfig utunN` shows the overlay address; `netstat -rn` has a route
   for the overlay prefix over `utunN`.
3. `ping` a peer; `thawr client status` shows a handshake.

### Windows (untested as of spec 003)

1. Place `wintun.dll` next to `thawr.exe`, run an elevated shell.
2. `thawr client up --interface Thawr ...`; `netsh interface ipv4 show
   addresses Thawr` shows the overlay address.
3. `ping` a peer.

If a step fails, the adapter code for that platform in `internal/wg`
(`addr_<os>.go`) is the place to look.

## Manual checklist for NAT traversal (spec 004)

Two devices behind different home routers, server on a public host.

1. `thawr client status --json` on each device lists `nat.local` (a
   LAN address) and `nat.reflexive` (the router's public IP);
   `nat.type` is `cone` on ordinary routers.
2. The peer shows `idle` in the PATH column (`probes: 0` in JSON) until
   traffic flows.
3. `thawr client ping <peer>` returns `direct` within 10 s with the
   peer's public `ip:port`; `ping` over the overlay works and the other
   device shows `direct` as well.
4. On a symmetric NAT (many carrier-grade NATs) the status line reads
   `NAT: symmetric`; two such devices end at `unreachable` until the
   relay (spec 005).
5. Two devices on the same LAN pick the LAN address as the path
   endpoint even though both have reflexive candidates.
6. The admin UI's "Show" under a peer lists the paths it reported.

## Manual checklist for the relay (spec 005)

1. Put one device behind a symmetric NAT (a phone hotspot usually is
   one) and `thawr client ping <peer>`: the path line ends in `relay`,
   `thawr client status --json` shows `relay.connected: true`,
   `relay.peers: 1`, and `ping`/SSH over the overlay work.
2. `/api/v1/status` on the server counts `relay.sessions`, `frames` and
   `bytes` growing; with `relay.max_bytes_per_second` set low, `drops`
   grows and the transfer slows.
3. Restart the server: `status` shows `relay.connected` false, then true
   again within seconds; traffic resumes without `client down`.
4. Move the relayed device to an ordinary network: within about a
   minute the peer reads `direct` and `relay.peers` drops to 0; the
   relay connection closes five minutes later.
5. `curl -k https://server/relay` without a token answers 401; the
   server log never contains payload bytes.

## Manual checklist for the policy (spec 006)

1. Start with no policy file: `thawr client status` on every device
   lists no peers; `thawr admin policy show` reports the empty
   default-deny policy.
2. Write a rule opening one port from one user to another, run `thawr
   admin policy reload`: both devices list each other within 5 s, the
   destination's `status` shows `filter.rules: 1`.
3. `nc` to the allowed port connects; to another port it times out and
   `filter.drops` grows on the destination; a reply to a connection
   the destination opened itself passes.
4. With kernel WireGuard `nft list table inet thawr` shows the chain
   with policy drop and one rule per policy entry; with `wireguard-go`
   the same behaviour comes from the userspace filter.
5. `thawr admin policy check bad.yaml` names the rule index and field;
   a reload of a broken file answers with the errors and `show` still
   prints the previous hash.
6. A member cannot create a token carrying a tag that `tagOwners` does
   not grant them (403 in the UI); an admin always can.

## Manual checklist for the CLI (spec 007)

1. `thawr client status` on a connected device: the first line ends in
   `connected (netmap #N, Ns ago)`, the second names the backend,
   interface, listen port and NAT type, the table has one row per
   visible peer plus `hub`, and the exit code is 0.
2. `thawr client ping <peer>` on an idle peer prints `path: idle →
   direct <ip:port>` (or `relay`), three echo replies, and exits 0;
   `client status` afterwards shows the path, the handshake age and
   RX/TX. `--count 0` skips the echoes; an unknown peer exits 2.
3. `thawr client status --json | jq .` shows the document from
   `docs/status.schema.json`; it never contains `node_secret` or a
   private key.
4. `thawr client status --watch` redraws every 2 s and exits 0 on
   Ctrl-C.
5. Stop the server: within a minute the first line reads `cached netmap
   (server unreachable since HH:MM; attempt N, next in Ns)`, the peers
   keep their paths, and the exit code is 1. Stop the client: the exit
   code is 3.
6. `thawr admin peer list` shows STATE, LAST SEEN, PATHS, VERSION and
   OS for every peer and `--online` keeps the connected ones; `thawr
   admin peer show <name>` lists the candidates, the reported paths and
   the compiled filter rules of the policy.

## Manual checklist for mobile peers (spec 008)

1. `thawr admin peer add-mobile --owner alice --name alice-phone`
   prints the T4 warning, a QR code that fits the terminal and the
   config; the private key appears nowhere in the server log or in
   `thawr.db` (`grep`). `--out phone.conf` writes the file with mode
   0600 and prints no config; `--no-qr` prints no code.
2. Scan the QR with the official WireGuard app (or `wg-quick up` the
   file on a Linux box) and activate the tunnel: within a minute
   `thawr admin peer list` shows `alice-phone static online` with a
   last-seen age, and alice's laptop lists it as `via hub` in
   `client status`.
3. From the phone, open something alice's policy allows on one of her
   peers (ssh, a web page); a denied port on another peer times out and
   that peer's `client status` filter counts the drop; a peer alice may
   not see does not answer at all.
4. `thawr admin peer delete alice-phone`: the phone loses connectivity
   within a second; `add-mobile` again yields a different key and the
   old tunnel stays dead.
5. In the admin UI, "Add mobile peer" opens the QR once in a dialog;
   after "Close and discard" there is no way to see the config again.

## Manual checklist for release and install (spec 009)

1. Download a release archive and `SHA256SUMS`, `sha256sum -c
   SHA256SUMS --ignore-missing` passes; `thawr version` prints the tag,
   `go1.x`, the platform and the commit; `--json` has the same fields.
2. macOS: `sudo thawr server install --public-addr ...` or `sudo thawr
   client install --server ... --token ... --fingerprint ...` writes
   `/Library/LaunchDaemons/thawr-<role>.plist` and the service is
   running (`sudo launchctl print system/thawr-client` shows `state =
   running`; `tail -f /Library/Logs/Thawr/thawr-client.log`). Reboot:
   the service is running again and `thawr client status` exits 0.
   `sudo thawr client uninstall` stops it and keeps the enrollment;
   `--purge --yes` removes `/Library/Application Support/Thawr`.
3. Windows (untested as of spec 009): in an elevated shell
   `thawr client install --server ... --token ... --fingerprint ...`
   creates the `thawr-client` service (`sc query thawr-client` shows
   RUNNING) with `wintun.dll` next to `thawr.exe`; it survives a
   reboot; `thawr client uninstall` deletes it. Its output goes to
   `%ProgramData%\Thawr\logs\thawr-client.log`. `thawr client down`
   leaves it STOPPED (not restarted 2 s later) until `thawr client
   start`; `sc qfailure thawr-client` lists the restart action.
4. Linux without systemd (Alpine, containers): `install` exits 2 with
   a message; `thawr client up` in the foreground still works.
5. `install` as a normal user exits 2 with `run as root (sudo)`; a
   binary under the home directory is refused unless `--bin` names it.
6. Replace the binary with a newer release and restart the service:
   the server logs pending migrations, the client reconnects without
   re-enrolling, and a client running an older release shows
   `client update available` in `thawr client status`.
7. While the service runs, `sudo thawr client up` exits 2 with `another
   thawr client is already running` and the service keeps its socket
   (`client status` still answers). Note the listen port from the
   `WireGuard:` line of `client status`, stop the service, bind another
   program to that port (`nc -u -l <port>`), and start the service
   while `nc` keeps it: the log says `listen port in use, choosing
   another`, status shows the new port, and the tunnel comes up.

## Manual checklist for names (spec 010)

1. Linux with systemd-resolved: after `thawr client up`, `resolvectl
   status thawr0` lists the client's overlay address as DNS server with
   `~thawr` as routing domain; `getent hosts <peer>.thawr` answers;
   `client down` leaves `resolvectl status` without the entry.
2. Linux without systemd-resolved (Docker host, Alpine): `/etc/hosts`
   gains the `# thawr begin` … `# thawr end` block with one line per
   peer; every other line is byte-identical (`diff` against a copy);
   `client down` removes the block; `client status` says `DNS: .thawr
   via hosts`.
3. macOS: `scutil --dns` lists a resolver for domain `thawr` after
   `client up`; `ping <peer>.thawr` works; `/etc/resolver/thawr` is
   gone after `client down` or `client uninstall`.
4. Windows (untested as of spec 010): `Get-DnsClientNrptRule` shows
   the `.thawr` namespace after `client up`; `Resolve-DnsName
   <peer>.thawr` answers; the rule is gone after `client down`.
5. Phone: re-scan a QR from a server with `dns.enabled` (the default);
   the WireGuard app shows `100.64.0.1` under DNS; the browser opens
   `http://<peer>.thawr:<port>` and ordinary websites still load
   (their names resolve through the hub, which forwards only the DNS
   query to its upstreams; the traffic itself takes the phone's normal
   route); a peer the policy hides does not resolve.
6. `client status` shows `DNS: .thawr via <method>`; `--json`
   validates with the `dns` object; `--dns off` omits both.
7. `dig @<self ip> -x 100.64.0.1` answers `hub.thawr.`;
   `dig @<self ip> example.com` is REFUSED; the same against the hub
   address forwards.

## Manual checklist for key pinning and the audit log (spec 011)

1. Two devices see each other. `thawr client rotate-key` on the laptop
   prints the `thawr client trust <laptop>` reminder; within seconds the
   desktop's `client status` header says `1 key changed: thawr client
   trust <laptop>`, the laptop's row reads `key changed`, `ssh
   <laptop>.thawr` fails to resolve and `client ping <laptop>` reports
   an unknown peer.
2. `thawr client trust <laptop>` on the desktop prints `trusted <laptop>
   (<old fp> → <new fp>)`; the row returns to `direct` and the name
   resolves again. `pins.json` in the state dir is mode 0600 and carries
   the new key.
3. Restart the desktop client before trusting: the laptop is still held
   (the pins, not the cached netmap, decide).
4. Admin UI as admin: the "Audit log" section lists the rotation
   (`peer:<laptop>`, `peer.rotate_key`, fingerprint), the login, and
   every token or peer action; "Load older" pages back; as a member the
   section is absent and `GET /api/v1/audit` answers 403.
5. `thawr admin audit --since 1h` and `--action peer.rotate_key --json`
   show the same rows; none contains a token secret or a full key.
6. With `audit: {retention_days: 1}` and an entry older than a day
   (`sqlite3` on a copy, or wait), the next start logs `audit: pruned
   old entries`.

## Manual checklist for the network lock (spec 012)

1. Two devices see each other. `thawr client lock init` on the laptop
   prints `network lock enabled (generation 1)`, one `signed <name>
   (<fp>)` line for the hub, the laptop and the desktop, and asks you to
   compare the fingerprints: `thawr client status` on the desktop shows
   the same fingerprint for its own key. Both status headers now read
   `lock: on` (`lock: on (signer)` on the laptop); `pins.json` carries
   the record and `lock.key` exists on the laptop only, mode 0600.
2. Enrol a third device. Within seconds the desktop's header says `1
   unsigned: thawr client lock sign <new>`, the row reads `unsigned`,
   the name does not resolve, and `thawr client trust <new>` on the
   desktop is refused with the `lock sign` hint. The new device's own
   `client lock status` says it is unsigned and its log names the
   signer command.
3. `thawr client lock sign <new>` on the laptop; the desktop releases
   it and `client ping <new>` finds a path. `thawr admin lock` lists
   the signer and no unsigned peer; `admin peer list` shows `yes` in
   SIGNED; `admin audit --action peer.sign` has one row per signature
   with fingerprints only.
4. `thawr client rotate-key` on the laptop prints `key rotated and
   signed`; the desktop switches without any `trust`. `rotate-key` on
   the desktop is held as `unsigned` on the laptop until `lock sign
   --all` there.
5. `thawr client lock key` on the desktop prints its public key and
   fingerprint; on the laptop `lock add-signer <desktop> <some other
   key>` is refused with "mismatch", `<fingerprint>` is refused as not
   a key, and `lock add-signer <desktop> <that key>` succeeds; the
   desktop's header shows `(signer)` and
   `lock disable` there turns the lock off everywhere (`lock: off`,
   `admin lock` says `disabled at generation N`). `lock init` on either
   signer turns it on again; a non-signer's `lock init` is refused.
6. Stop the server, edit `meta.lock_record` in `thawr.db` to a record
   signed by some other key (or delete it) and start again: every
   client keeps its pinned record, `client lock status` prints the
   warning, and nothing is released or held that was not before.
7. Enrol a fresh device with `--lock-signer <laptop lock public key>`
   (from `client lock status` on the laptop): it adopts the record.
   Enrol another with the key of some other signer (or any other valid
   key): `client lock status` there shows the
   first record refused, `client status` lists no hub and no peers,
   and nothing works until the person fixes the key (`down --forget`,
   enrol again). Restarting the first device with a
   different `--lock-signer` exits 2. `lock init` from a device owned
   by a member is refused by the server.

## Manual checklist for subnet routers and exit nodes (spec 013)

Needs a Linux router with a LAN behind it (a NAS or a Raspberry Pi with
a printer next to it) and a second Linux device to use it; macOS and
Windows install subnet routes but refuse the router role and the
exit-node selection in this release.

1. On the router: `thawr client up --advertise-routes 10.1.0.0/24
   --advertise-exit-node`. `client status` shows `Routes: advertising
   10.1.0.0/24 (pending approval: ...), 0.0.0.0/0 (pending approval:
   ...)`; `sysctl net.ipv4.ip_forward` reads 1; the other devices do
   not see the router. On the Mac the same flags exit 2 with the Linux
   hint.
2. `thawr admin peer routes list <router>` lists both as `pending`;
   `admin peer routes approve <router> 10.1.0.0/24` and `approve
   <router> --all`; `admin audit --action route.approve` has two rows
   and `route.advertise` two more.
3. Add `dst: ["10.1.0.0/24:*"]` for your laptop's user and `dst:
   ["internet:*"]` for it to the policy, `admin policy reload`. The
   laptop's `client status` shows `Routes: 10.1.0.0/24 via <router>`,
   `ip route` has `10.1.0.0/24 dev thawr0`, and `ping 10.1.0.<host>`
   answers. `nft list table inet thawr` on the router shows the
   `forward` chain with one rule per laptop and the `postrouting`
   masquerade; `tcpdump -i eth0 host 10.1.0.<host>` on the router
   shows the packets leaving with the router's LAN address.
4. Change the rule to `10.1.0.0/24:22`: `ssh 10.1.0.<host>` connects,
   `curl http://10.1.0.<host>` times out, and the router's `client
   status` filter line counts the drop.
5. On the laptop: `thawr client exit-node <router>` prints `exit node:
   <router> (active)`; `curl https://ifconfig.me` shows the router's
   public address; `ip rule` lists the two thawr rules and `ip route
   show table 0x7a77` the default through `thawr0`; the control
   connection stays `connected` and `client ping <router>` still finds
   the direct path. `thawr client exit-node off` restores the previous
   public address; `ip rule` and the table are empty again. `client
   exit-node <peer without the flag>` exits 2. On the Mac the
   selection exits 2 with the Linux hint.
6. `thawr admin peer routes revoke <router> 10.1.0.0/24`: the laptop
   loses the route and the peer within seconds (`ip route` no longer
   lists it); `client up` on the router without `--advertise-routes`
   keeps advertising, `client up --advertise-routes ""` withdraws and
   the approval of the exit node is gone too (`routes list`).
7. Stop the server, insert a row for `10.9.0.0/24` on the router into
   `peer_routes` with `approved_at` set, start it, and add a rule for
   it: the laptop installs the route, packets reach the router and its
   forward chain's drop counter grows; nothing reaches the LAN.
8. `thawr client down` on the router restores `ip_forward` to its
   previous value and removes the `inet thawr` table; on the laptop
   `client down` leaves no route, rule or table behind.

## Manual checklist for operations (spec 014)

Needs the VPS server, a second Linux VM (or a fresh VPS) as the new
host, and an enrolled laptop.

1. On the server: `sudo thawr admin backup --out /root/b.tar.gz`
   prints the size and sha256; `ls -l /root/b.tar.gz` shows
   `-rw-------`; `tar tzf /root/b.tar.gz` lists `manifest.json` first,
   then `thawr.db`, `server.key`, `tls/cert.pem`, `tls/key.pem`,
   `config/server.yaml`, `config/policy.yaml`; `thawr admin audit
   --action backup.create` has the row with the same sha256.
2. From the laptop, `curl -k https://<server>/api/v1/backup` answers
   404, also from a browser logged in as admin.
3. Start a second `sudo thawr server --config /etc/thawr/server.yaml`
   next to the service: it exits at once with `another thawr server is
   using /var/lib/thawr`, and the service keeps running.
4. Copy the archive to the new host, install the same `thawr`, and run
   `sudo thawr server restore b.tar.gz` with no `/etc/thawr` there: it
   prints the peer count, the TLS fingerprint the laptop pinned, and
   `config ... written from the backup`. Running it again exits 2 with
   `is not empty`; `--force` moves `/var/lib/thawr` to
   `/var/lib/thawr.pre-restore-<time>` and restores again.
5. Point `public_addr`'s DNS name at the new host and start the service
   (`sudo thawr server install` or `systemctl start thawr-server`): the
   laptop's `client status` reads `connected` again within a minute
   without `client up`, `trust` or re-enrolment; `admin peer list`
   matches the old server.
6. Cut the last byte off a copy of the archive (`cp b.tar.gz c.tar.gz
   && truncate -s -1 c.tar.gz`): `server restore c.tar.gz` exits 2
   with `invalid backup archive` and leaves `data_dir` untouched.
7. Metrics: `sudo curl --unix-socket /var/lib/thawr/admin.sock
   http://thawr/metrics` lists `thawr_peers{kind=...}`,
   `thawr_peers_online`, `thawr_relay_*`, `thawr_stun_requests_total`,
   `thawr_login_failures_total` and `thawr_audit_rows`, and none of the
   peers' names or addresses. A wrong password in the admin UI raises
   `thawr_login_failures_total` by one. With `metrics: {listen:
   127.0.0.1:9469}` and a restart, `curl 127.0.0.1:9469/metrics` gives
   the same text and `curl 127.0.0.1:9469/api/v1/status` a 404; without
   the key, `ss -ltn` shows no such port. `curl -k
   https://<server>/metrics` does not return metrics.
8. ACME (VPS with a DNS name, port 443 open, the laptop on 0.2): set
   `tls: {mode: acme, email: <you>, acme_directory:
   https://acme-staging-v02.api.letsencrypt.org/directory}` and
   `min_client_version: "0.2"`; `server --check` prints no warning.
   After a restart the log has `acme certificate ready` within a
   minute and `data_dir/acme` holds the account key and the
   certificate (0600). `curl -v https://<domain>/` shows the staging
   issuer (`(STAGING)` in its name) instead of the self-signed one, and
   `openssl s_client -connect <domain>:443 -servername
   thawr-pinned.invalid` shows the fingerprint `server ready` prints.
   The laptop's `client status` stays `connected` throughout. Delete
   `data_dir/acme/<domain>` and restart: the browser certificate
   changes, the laptop notices nothing. Without `min_client_version`
   (or with `listen.https` off port 443) `server --check` warns.

## Manual checklist for the IPv6 overlay (spec 015)

Needs the VPS server, two Linux devices (one of them the exit node from
spec 013), a Mac, a Windows PC and a phone, all upgraded unless a step
says otherwise.

1. Upgrade the server: the log line `ipv6 overlay ready` names a
   `fdXX:XXXX:XXXX::/64` and `generated=true`; a restart keeps it
   (`generated=false`). Set `overlay.ipv6` to another `/64` and restart:
   the server refuses with `overlay.ipv6 changed`. Remove the key again.
   `ip -6 addr show thawr0` shows `<prefix>::6440:1/64`;
   `sysctl net.ipv6.conf.all.forwarding` reads 1, and on a VPS whose
   IPv6 comes from router advertisements `ip -6 route` still has its
   default route an hour later (`accept_ra` reads 2 on its interface).
2. `thawr admin peer list` shows an IPV6 column with every peer's
   address ending in its IPv4 address in hex.
3. Before upgrading a Linux client, its `client status` shows no IPv6
   and it still reaches every peer over IPv4. Upgrade it: the log has
   `ipv6 overlay address`, `ip -6 addr show thawr0` has its `/64`
   address (no `tentative` flag), `state.json` has `ipv6` and
   `overlay_ipv6`, and `client status` lists both addresses on the
   self line.
4. With both Linux clients upgraded: `ping -6 <peer>.thawr` and
   `ping -6 <peer ipv6>` answer; `dig AAAA <peer>.thawr @<own ipv4>`
   and `dig -x <peer ipv6> @<own ipv4>` answer; `ssh -6 <peer>.thawr`
   connects. With a policy that opens only port 22, `curl -6
   http://[<peer ipv6>]:8080` times out and the peer's filter counts
   the drop; `nft list table inet thawr` on the peer has the `ip6
   saddr` rules and the `icmpv6 type 1-4` and `133-137` rules.
5. Add a phone (`admin peer add-mobile`): the QR's config has
   `Address = <v4>/32, <v6>/128` and the IPv6 prefix in `AllowedIPs`.
   On the phone, a ping app reaches a Linux peer's IPv6 address; a
   policy that denies the port denies it over IPv6 as well. A phone
   added before the upgrade keeps working on IPv4.
6. Exit node: on the laptop, `client exit-node <router>`;
   `curl -6 https://ifconfig.co` shows the router's public IPv6
   address (the laptop's own native IPv6 no longer leaks); `ip -6 rule`
   lists the two thawr rules and `ip -6 route show table 0x7a77` the
   default through `thawr0`; `nft list table inet thawr` on the router
   has `ip6 saddr <prefix>/64 masquerade`. `client exit-node off`
   restores the native IPv6 address. With an exit node not yet
   upgraded, `curl -4` goes through it and `curl -6` leaves natively.
7. macOS: after `client up`, `ifconfig utunN` shows the `inet6`
   address with `prefixlen 64`, `netstat -rn -f inet6` routes the
   `/64` through it, `ping6 <peer>.thawr` answers. As hub: `sysctl
   net.inet6.ip6.forwarding` reads 1.
8. Windows: `netsh interface ipv6 show addresses thawr0` lists the
   address; `ping -6 <peer>.thawr` answers.
9. A Linux host booted with `ipv6.disable=1`: the client runs with
   IPv4 only (no IPv6 in its status) and other peers do not list an
   IPv6 address for it; a server there logs that the hub has no IPv6
   address and keeps serving IPv4.

## Manual checklist for relay nodes (spec 016)

Needs the VPS server, a second VPS for the relay (port 443 open, a DNS
name such as `relay-1.example.com`), and two Linux devices on different
networks, both upgraded. To force the pair onto a relay, block direct
UDP on one of them on every interface except `thawr0` and loopback.
The rules sit in a chain of their own that hands overlay traffic back
to `OUTPUT`, so the host's own rules still apply to it. Do this from a
local console or other out-of-band access: the block also cuts a
management VPN that runs over UDP.

```
sudo iptables -N THAWR_RELAY_TEST
sudo iptables -A THAWR_RELAY_TEST -o thawr0 -j RETURN
sudo iptables -A THAWR_RELAY_TEST ! -o lo -p udp ! --dport 53 -j DROP
sudo iptables -I OUTPUT -j THAWR_RELAY_TEST
# at the end:
sudo iptables -D OUTPUT -j THAWR_RELAY_TEST
sudo iptables -F THAWR_RELAY_TEST
sudo iptables -X THAWR_RELAY_TEST
```

1. On the server: `sudo thawr admin relay token --name relay-1` prints
   the token id, the name and the token once; `admin audit --action
   relay.token` has the row and no token in it. Using the token with
   `client up` is refused with the same message as an unknown token,
   and an enrolment token is refused by `relay up`.
2. On the relay host: `sudo thawr relay up --server https://<server>
   --token <token> --public-url https://relay-1.example.com:443`
   without `--fingerprint` shows the server's fingerprint and stops;
   compare it with `server ready` and run again with `--fingerprint
   sha256:...`. Within 10 s `admin relay list` shows `relay-1` online
   with version and URL, `admin relay show relay-1` the fingerprint,
   and `relay status` reads `attached for ...`. `ls -la
   /var/lib/thawr-relay` shows the directory 0700 and `relay.secret`
   and `tls.key` 0600; `journalctl` and the status show no token,
   secret or ticket. The admin UI's "Relays" table lists it. `sudo ss
   -lntup | grep thawr` on the relay host shows one TCP listener on
   443 and nothing else.
3. With UDP blocked on one device, start `ping <peer>.thawr` and
   leave it running: the first echoes may be lost while the pair
   chooses a relay, since a peer without traffic does not relay. Then
   both devices' `client status --json` show `"home_relay":
   "relay-1"`, the peer line of `client status` reads `relay
   (relay-1)`, the ping answers, and `relay status` shows two
   sessions and the frame count rising; on the server,
   `thawr_relay_frames_total{relay="server"}` in `/metrics` stays put
   while `thawr_relay_frames_total{relay="<relay id>"}` rises.
4. Remove the policy grant between the two devices and `admin policy
   reload`: the ping stops within 5 s and neither device's `client
   status` lists the other any more. The relay's drop and violation
   counters need not move: the devices may stop sending before a frame
   reaches the relay (the relay's refusal itself is covered by unit
   tests). Restore the grant and the ping answers again.
5. `sudo thawr relay down` on the relay host prints `relay stopped`;
   the ping continues within 15 s, the peer line reads `relay`, and
   the server's relay frame counter rises. `relay up` again (no flags
   needed) and both devices move back to `relay-1` within a few
   minutes.
6. Stop the server (`systemctl stop thawr-server`): `relay status`
   reads `unreachable for ...; sessions are kept for another ...` and
   the ping keeps answering; a third device that was not on the relay
   cannot reach anyone through it. After the grace period (5 min, or
   `--server-grace`) the sessions are closed. Start the server again:
   the relay reattaches and the devices return to it.
7. A device still on 0.1 and an upgraded one reach each other through
   the server's relay; the old one's `client status` names no relay.
8. Service: `relay down --forget`, `admin relay delete relay-1`, a new
   token, then `sudo thawr relay install --server ... --token ...
   --fingerprint ... --public-url ...`: `systemctl status thawr-relay`
   is active, the unit file holds no token, `relay stop` and `relay
   start` work, and after a reboot the relay is online again. `relay
   uninstall --purge --yes` removes the service and the state
   directory's secrets; `admin relay delete relay-1` drops it from
   every netmap within one generation and `admin audit --action
   relay.delete` has the row.
