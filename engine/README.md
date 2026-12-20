# CloakLink engine spike

Maintained Windows-only extension of the pinned sing-box 1.12.12 source. The
Tauri backend uses this engine for PC capture in VPN mode and for the
capture-free LAN SOCKS5/HTTP listeners in Proxy mode. The official
`tools\sing-box.exe` remains separate and serves the optional VPN-mode LAN
proxies. No server change is required. Live-policy UI controls and the
infinite reconnect supervisor are implemented in the app; see `CLOAKLINK.md`
for the Tauri command contract.

Proxy-mode inbounds (`lan-socks` / `lan-http`) never attribute remote LAN
clients to local processes and always suppress the engine's own process. Only
an unambiguous local loopback socket owner can supply process/EXE/PID match
metadata; domain and IP rules still apply without an owner.

## Build and verify

From the project root with Git, Go and Python 3.10+ available:

```powershell
pwsh -File scripts\build-engine-spike.ps1
# Also run the Go race detector (requires a Go-compatible Windows C compiler):
pwsh -File scripts\build-engine-spike.ps1 -Race
```

The script fetches the exact upstream commit in `upstream.json`, verifies HEAD,
checks/applies `integration.patch`, copies `overlay`, and uses the pinned Go
toolchain with read-only module resolution, trimpath and no embedded build ID.
It runs the policy/socket contract tests and real executable/API routing tests
before producing `tools\cloaklink-engine-spike\cloaklink-engine.exe`, its hash
manifest, upstream license and patched corresponding-source ZIP. Large build
scratch/cache files live under `.amp\in` and are deleted after the build.
Initial Go/module downloads may still use the user's Go module cache. Nothing
overwrites the official engine. Source ZIPs are not byte-reproducible (ZIP timestamps);
the binary is intended to be reproducible for the pinned inputs/toolchain.

`scripts/package-release.ps1` checks the pin and binary/source/patch hashes in
the manifest, packages `tools\cloaklink-engine.exe`, and includes its manifest,
license, README and corresponding-source ZIP under `licenses\cloaklink-engine`.
Build the engine before building a release. The app never silently substitutes
the official engine when the maintained binary is missing or incompatible.

The tags are deliberately limited to **with_clash_api,with_gvisor**, enough for
the spike's API and existing mixed-stack TUN design. This is not feature parity
with every protocol tag in the official bundled binary.

To rebuild directly inside an extracted `corresponding-source.zip` (which
already contains the patched code), run:

```powershell
$env:GOTOOLCHAIN='go1.26.1'; $env:CGO_ENABLED='0'; $env:GOWORK='off'
go build -mod=readonly -trimpath -buildvcs=false -tags with_clash_api,with_gvisor -ldflags '-s -w -buildid= -X github.com/sagernet/sing-box/constant.Version=1.12.12-cloaklink-spike.1' -o cloaklink-engine.exe ./cmd/sing-box
python cloaklink_test_spike.py --engine .\cloaklink-engine.exe
```

Run the standalone executable tests again with:

```powershell
python engine\test_spike.py --engine tools\cloaklink-engine-spike\cloaklink-engine.exe
```

These tests bind only loopback listeners and use two independently identified
HTTP CONNECT marker outbounds. They do not create a TUN adapter, connect OpenVPN,
change routes/firewall/settings, or contact an external destination. Synthetic
destination IPs stay inside those local marker proxies.

### Opt-in real TUN/VPN acceptance

With the app disconnected and an existing saved device profile, run from an
**administrator terminal** in this workspace:

```powershell
python engine\test_tun.py
```

This temporarily captures public traffic using the spike, real Cloak/OpenVPN,
and two test Wintun adapters. It reads the existing DPAPI profile without
provisioning or modifying the server. Run only when a brief VPN test session is
acceptable; it refuses an existing CloakLink adapter. It needs the dependencies
already used by the app, including OpenVPN in `%ProgramFiles%\OpenVPN\bin`.
Plaintext runtime material is ACL-restricted and removed in normal/error cleanup;
an abrupt harness/OS crash is not covered by the app's Job Object lifecycle.

Executed on Windows on 2026-11-11: HTTPS and UDP/STUN independently reported
VPN egress `57.131.161.204` versus Direct `41.41.95.158`. Two instances of the
same Python EXE were isolated by PID/creation time, then swapped immediately
after acknowledgement without restarting capture, Cloak or OpenVPN. Existing
HTTPS traffic retained its old route/provenance; targeted closure and new-flow
routing passed. EXE-wide, literal CIDR, exact-domain and wildcard routing passed,
with same-destination Direct controls after rule removal. Domain probes used
ordinary TUN traffic with TLS sniffing, not a SOCKS-supplied hostname.

VPN-default Direct exceptions, DNS responses with a VPN-bound resolver outbound,
LAN gateway reachability and VPN-selected public IPv6 rejection also passed.
The IPv6 check requires TLS failure **and** a policy-reject log: TUN's local TCP
handshake alone can succeed before routing. No physical IPv6 default route was
available, so Direct IPv6 Internet delivery remains unproven. Cleanup restored
the baseline route table and Direct egress, left no owned children/adapters, and
verified hashes of the saved settings/profile and official engine were unchanged.

Results and engine/transport logs are written under `.amp\in\artifacts` as
`tun-spike.json` and `tun-spike-*.log`. Logs can include unrelated captured traffic;
keep them local and review before sharing. The harness is opt-in and is not part
of the loopback build gate. This verifies the engine with its real network
neighbors, **not desktop IPC/UI integration**.

For the expanded edge suite (allow several minutes), use:

```powershell
python engine\test_tun.py --edges
```

This additionally starts an authenticated, temporary HTTP/SOCKS proxy bound to
the physical LAN address, then deliberately kills only test-owned proxy,
capture, OpenVPN and Cloak processes. No firewall rules are added. Evidence is
separate: `tun-spike-edges.json` and `tun-spike-edges-*.log`.

Executed edge checks on 2026-11-11:

- Two TLS hostnames forced to the same `1.1.1.1` destination routed separately
  by SNI. Without SNI, the request used the default with an empty exported host.
  Querying `one.one.one.one` first verified an actual A answer containing
  `1.1.1.1`; a subsequent no-SNI request to the other hostname still used Direct
  with an empty host, and its visible-SNI control used the correct hostname.
  These are representative cache/shared-IP probes, not universal attribution.
- curl using DoH still matched a visible TLS hostname and used VPN egress.
  A fresh curl with an unavailable DoH endpoint failed resolution (exit 6)
  instead of silently succeeding through ordinary DNS.
- Random `.local`, `.lan` and `.home.arpa` queries followed the local resolver
  policy and received NXDOMAIN from the configured physical resolver (here
  `8.8.8.8`). This proves resolver selection, not successful local-name service.
- The same UDP socket retained VPN egress after the policy changed to Direct.
  Targeted association closure made its next datagram use Direct; a fresh UDP
  socket already used Direct before closure.
- HTTP CONNECT and SOCKS5 remained VPN-only while PC defaults changed Direct
  → VPN → Direct. Wrong passwords were denied (HTTP reset; SOCKS auth failure),
  and a public IPv6 SOCKS target was rejected. This used same-machine clients on
  the physical LAN address, not a second device/firewall traversal.
- A two-minute check alternated 24 PID policies, verified 48 new HTTPS requests
  and 48 exchanges on pre-existing Direct connections, and kept all four
  capture/transport/proxy processes alive. This is a short stability check, not
  a throughput benchmark, heavy-load test or multi-hour soak.
- Killing the proxy did not break PC VPN routing. Killing capture removed its
  adapter and restored Direct connectivity while VPN/Cloak stayed alive.
  Restarting capture reset policy to revision `0`, default VPN; clients must
  reinstall their desired policy for each new engine session.
- Killing OpenVPN or Cloak caused VPN-selected requests to fail, not return
  Direct egress, while Direct controls still succeeded. Proxy requests also
  failed after OpenVPN stopped. Restarting OpenVPN restored selected egress.
  Final cleanup restored routes and unchanged protected-file hashes.

ECH remains unproven: installed Schannel curl rejects `--ech hard` as unsupported.
No physical IPv6 default route was available for Direct IPv6 delivery. Forced
OS PID reuse, second-device LAN access, longer/load tests and abrupt harness/
desktop-owner crash handling remain untested. Component-kill probes verify
engine/network behavior with explicit harness teardown, **not** the desktop
heartbeat or its kill-on-close Job Object. Upstream proxy authentication errors
can log the submitted failing password; the probe used a disposable literal,
and raw proxy diagnostics must be reviewed/redacted before sharing.

## Configuration contract

Add this rule set to the engine's static configuration:

```json
{"type":"cloaklink","tag":"cloaklink-live"}
```

It returns true for a **VPN** decision and false for **Direct**. Configure static
terminal routing to send matching flows to the VPN outbound and unmatched flows
to Direct. Keep endpoint/LAN/DNS safeguards **before** these rules. For the
current IPv4-only VPN, use the same policy match on the public IPv6 rejection
rule, followed by the VPN route rule:

```json
{
  "rule_set": [{"type":"cloaklink","tag":"cloaklink-live"}],
  "rules": [
    {"ip_version":6,"rule_set":"cloaklink-live","action":"reject"},
    {"rule_set":"cloaklink-live","action":"route","outbound":"vpn"}
  ],
  "final":"direct"
}
```

This fragment omits the existing app's transport exclusions, DNS rules and
interface-bound outbounds. It is **not** a complete safe production VPN config.
Reserve the custom set for these terminal policy decisions: place sniff/resolve
actions ahead of it and do not use it as a general DNS/sniffing condition. The
decision is pinned on the first policy evaluation within a route evaluation so
an update cannot change it between the IPv6 guard and terminal route rule.

Startup revision `"0"` chooses VPN until the client installs its desired policy.
Revisions reset on engine restart and belong to that engine session. Existing
process discovery is requested from startup, even with zero user rules.

## Acknowledged policy API

`GET /cloaklink/policy` returns active `{revision, default, ruleCount}`.
`PUT /cloaklink/policy` replaces the whole ordered policy:

```json
{
  "baseRevision":"0",
  "default":"direct",
  "rules":[
    {
      "id":"browser-site-exception",
      "route":"direct",
      "match":{"exe":"C:\\Apps\\browser.exe","wildcard":"*.example.com"}
    },
    {
      "id":"running-instance",
      "route":"vpn",
      "match":{"process":{"pid":1234,"birth":"134388258872818079"}}
    },
    {
      "id":"destination-subnet",
      "route":"vpn",
      "match":{"ipCidr":"203.0.113.0/24"}
    }
  ]
}
```

- First matching rule wins, otherwise the default. All fields within one match
  are AND conditions. Rules need unique nonempty IDs; an empty matcher is rejected.
- EXE matches normalized absolute Windows paths case-insensitively, not basename
  or process children. PID scope requires **PID plus kernel creation time**;
  PID alone is not accepted. Creation time is a decimal string to avoid JS loss.
- `ipCidr` is a literal destination address/subnet; use `/32` or `/128` for one
  address. It does not resolve domain names into IP rules and does not match a
  speculative DNS-answer address list.
- `domain` is exact; `wildcard` accepts only leading `*.` and matches nested
  subdomains but not the apex. Both use lowercase IDNA hostnames and accept a
  trailing dot. They require an available domain signal; no hostname means no
  domain match. There is no arbitrary regex/glob language.
- **200** is sent only after the immutable snapshot is active. A new route
  evaluation begun after that response sees it or a newer successful update.
  A flow already being classified may retain the preceding revision.
- **409** means stale base revision; response includes `active` state. Exactly
  one concurrent writer can succeed with a given base revision. **400** means
  invalid policy/JSON; neither failure publishes anything. Limits: 1 MiB request,
  1,000 rules, 128 bytes per ID. Unknown fields and extra JSON documents fail.
- GET is runtime metadata, not a saved policy document. The client owns policy
  persistence. If an HTTP outcome is unknown, read active state and reconcile
  with the session's serialized writer; do not blindly retry or assume rollback.
  State metadata alone cannot identify a particular request if other writers
  have subsequently changed the policy.
- Updates do not disconnect existing flows or migrate public source IPs. Use the
  existing authenticated `DELETE /connections/{id}` only after applying the
  policy when intentional reconnection is requested. Apps must reconnect.

The endpoint is mounted only for an **explicit IP loopback controller** with a
secret at least 32 bytes long. Use a fresh cryptographically random secret per
engine session and send it in `Authorization: Bearer …`; query-token auth is not
accepted here. Requests must come from loopback, have no browser `Origin`, and
PUT must use `application/json`. A secretless/short-secret or wildcard/public
controller does not expose this endpoint. This does not harden or change every
other upstream Clash endpoint. Same-user malware/admin access is outside this
boundary; the Tauri backend, not browser JavaScript, should own the secret.

## Process attribution and provenance

Windows process lookup reads creation time and EXE path from the same process
handle. Socket-table queries require a unique matching owner and recheck owner
after querying the handle. Shared UDP bindings across different PIDs return
unknown instead of taking the first row. Unknown/access-denied ownership means
process conditions do not match; remaining destination rules/default still apply.
This is not a WFP security boundary: socket tables are snapshots, and high churn,
protected processes and PID/socket reuse can still prevent reliable attribution.

`GET /connections` adds `processID`, decimal-string `processBirth`, and
`metadata.cloaklink = {revision, ruleId, route}`. An empty rule ID means the policy
default; null provenance means the flow bypassed this policy. These are the
original flow's values, not a reinterpretation under today's rules. The `chains`
field still describes its actual outbound chain. A policy value `vpn` is an
intent, not proof that packets reached an Internet VPN egress.

## Maintenance and remaining gates

Keep all new source/tests in `overlay`; keep only upstream integration edits in
`integration.patch`. On upstream upgrades, inspect every hunk and rerun the
contracts rather than accepting fuzzy application. The new policy owns an
atomic snapshot; it does not depend on the older watched LocalRuleSet's mutable
slice publication or change unrelated rule-set behavior.

The build/test scripts provide repeatable loopback and opt-in real-network gates.
Remaining before app adoption: ECH and broader domain-attribution limits,
Direct IPv6 delivery, second-device LAN traversal, long-duration/load and owner-
failure checks, profile/settings migration, Tauri IPC/UI wiring and full release
packaging. Forced operating-system PID reuse is not exercised by the tests;
incorrect creation times and exit/relaunch are covered. No production routing
or app code is changed by this spike.

Upstream licensing and notices remain in the fetched source and output license.
The modified engine is an independent CloakLink experiment, not an official
SagerNet release. Do not distribute a binary without the applicable notices and
corresponding source/build information.
