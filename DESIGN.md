# Design notes

This document explains the main design decisions in honeyintel, the trade-offs behind them, and
the threat model of the honeypot itself.

## 1. Goals and non-goals

**Goals:** collect real attacker behaviour safely; turn it into findings an analyst can trust
(explained, mapped to ATT&CK, backed by evidence); make the pipeline reproducible and testable;
make deployment hard to get wrong.

**Non-goals:** catching sophisticated targeted attackers (they avoid honeypots), malware
analysis, attribution, or acting against attackers in any way.

## 2. Why low-interaction

| | Low-interaction (this project) | High-interaction (real OS) |
|---|---|---|
| Risk to the operator | Very low: nothing attacker-controlled executes | High: the box *is* compromised; containment is the whole job |
| Data richness | Credentials, scans, exploit attempts, first post-login steps | Full intrusion chains, real malware |
| Fingerprintability | Higher (canned output) | Lower |
| Operating cost | Runs unattended on a 1 GB VPS | Needs monitoring, snapshots, egress control, legal care |

Most internet-wide attack traffic is automated and stops at, or right after, the login. A
low-interaction honeypot captures almost all of that value with a small fraction of the risk, and
it is the right choice for a project that will run unattended. The fake shell is "low" on purpose:
it fakes `wget` success so that the *next* step (`chmod +x`, `./x`, cron) is revealed, but it never
fetches, writes to disk or executes.

## 3. Sensors

### Fake shell
A quote-aware lexer handles `;`, `&&`, `||`, `&`, pipes, redirections, `$(...)`, backticks and
`$VAR`, so attacker one-liners are understood the way bash would split them, then dispatched to
~170 pure-Python handlers working on a per-session in-memory filesystem (copy-on-write overlay,
256 KB cap). Safety properties are structural rather than "careful coding":

* the module imports nothing that can execute or connect; `tests/test_safety.py` enforces this
  with an AST scan of the whole `sensors` package and runtime tripwires;
* attacker input is never compiled as a regular expression (`grep` does literal matching), so
  there is no ReDoS surface;
* `sleep` returns immediately, recursion (`sh -c`, nested `$(...)`, scripts piped into `sh`) is
  depth-limited, and every line has a command budget and an output cap.

Running attacker-supplied scripts *through the fake shell* (e.g. `echo <base64> | base64 -d | sh`)
is safe because it is just more scripted text processing; it reveals what the script would have done.

### SSH (asyncssh)
asyncssh provides a correct SSH implementation without writing crypto. HASSH needs the client's
raw `SSH_MSG_KEXINIT`; asyncssh keeps it (privately) for the exchange hash, so the sensor reads
`conn._client_kexinit` and parses it with its own tested parser. If a future asyncssh renames the
attribute, HASSH silently disappears but nothing else breaks. SFTP/SCP, agent and X11 forwarding
are disabled, port-forward requests are logged and refused, reverse DNS is off, and host keys are
persisted so the fingerprint is stable across restarts (a changing host key is a honeypot tell).

### HTTP (hand-rolled)
A framework would reject malformed requests before the honeypot sees them - and malformed
requests (TLS hellos on port 80, SSH banners, garbage) are exactly what scanners send. The bounded
asyncio parser logs them as `protocol.error`, classifies binary protocols from the first byte
(TLS clients send their hello and then *wait*, so waiting for a newline would lose them), and caps
the request line, header count/size and body, with a timeout on every read.

### Honeytoken
The decoy `/.env` and `/.git/config` contain a per-deployment random password. It exists nowhere
else, so any authentication with it is proof of credential harvesting - the highest-confidence
detection in the system, and it links the IP that stole the secret to the one that used it.

### Login policy
A configurable fraction of password attempts succeeds, after a minimum number of failures counted
both per connection and per source IP (many bots try one password per connection). Accepted pairs
are remembered so returning attackers get back in, which keeps the illusion consistent.

### Common event schema
Every sensor writes the same JSON Lines envelope (`schema`, `event_id`, `timestamp`, `sensor`,
`event_type`, `session_id`, `src_ip`, `src_port`, `dst_port`, `payload`). JSONL is append-only,
human-greppable, trivially shippable, and decouples the internet-facing sensors from the analysis
stack - the sensor container never needs database drivers or ML libraries. Lines are pure ASCII
(`ensure_ascii`), so attacker escape sequences cannot inject into an analyst's terminal.

### Resource safety
Per-sensor admission control (global concurrency, per-IP concurrency, per-IP token bucket),
bounded LRU state, size-rotated logs with bounded retention, capped and gzipped payload blobs with
a total quota, per-session idle and total timeouts, and rate-limited `sensor.ratelimit` events so
the limiter itself cannot flood the log.

## 4. Engine

### Storage: SQLite + WAL
One honeypot produces thousands to a few million events a month - well within SQLite's comfort
zone, with zero operations. WAL lets the dashboard read while the engine writes; `busy_timeout`
plus a jittered exponential-backoff retry wrapper handles the remaining lock contention. The
dashboard opens the file read-only. Engines use `NullPool`: each connection is closed as soon as
it is released, because opening a local SQLite file costs microseconds and no handle should
outlive its query (Windows file locks, `ResourceWarning`s on Python 3.13+). A fleet of sensors
would warrant PostgreSQL (see roadmap).

### Ingestion
Streamed line by line in binary mode with a per-line size cap (huge files use constant memory),
inserted in batches inside short transactions, and idempotent through
`INSERT ... ON CONFLICT(event_id) DO NOTHING`. Per-file offsets make runs incremental; a changed
first line resets the offset (rotation/truncation); a partial trailing line is left for the next
run; `.gz` archives are read once. Malformed lines never stop ingestion - they are counted, logged
at a throttled rate and copied to a size-capped quarantine file. A normalisation layer maps both
the native schema and Cowrie JSON onto the same rows, promoting frequently queried fields
(username, command, path, HASSH...) to columns and keeping the full payload as JSON.

### Session reconstruction
Two levels:

1. **Connection** (`session_id`) - assigned by the sensor, authoritative for event order within a
   TCP connection.
2. **Attacker session** (`attacker_session`) - all events from one source IP across connections
   and sensors, split when the IP is silent for more than `session_gap_minutes` (default 30). A
   brute-forcer opening 200 short connections in ten minutes is one attacker session.

The key is a hash of (IP, session start), so recomputation is stable. Trade-offs: carrier-grade
NAT can merge different actors behind one IP, and very slow attackers are split into many
sessions - which is why credential rules aggregate per IP over the analysed window, not per session.

### Enrichment
Offline `.mmdb` databases - MaxMind GeoLite2 or the account-free DB-IP Lite, read with `maxminddb`,
no web API - an optional static JSON override, and a list of
cloud/hosting ASNs plus name keywords for "rented infrastructure" tagging. Each provider is
optional and failure-tolerant. **Reverse DNS is off by default**: a PTR query for an attacker's IP
can be answered by a DNS server the attacker controls, telling them they were looked up. The
engine container runs with no network at all.

### Why rules *and* Isolation Forest
Rules encode known behaviour precisely and explain themselves in domain terms ("15 passwords
against `root` in a minute"); they are the backbone and are mapped to specific ATT&CK techniques.
Their blind spot is the unknown. Isolation Forest needs no labels (honeypot data has none),
scales linearly, copes with heavy-tailed behavioural features after a log transform, and produces
a *ranking* - exactly what an analyst needs to find the handful of interesting actors among
thousands of identical bots. The two are complementary: ML findings inherit the ATT&CK mapping of
the IP's rule findings, report which features deviate most, and explicitly note when no rule
fired ("may reveal behaviour the rules do not cover yet").

### Credential attack shapes
Brute force, spraying and stuffing are classified as **mutually exclusive shapes** per (IP,
service) from four numbers (attempts, distinct usernames U, distinct passwords P, distinct pairs):
spraying when P/U is small, password guessing when there are many passwords per account,
stuffing when there is about one password per account across many accounts. Exclusivity keeps
findings readable (one label per behaviour) and makes per-category evaluation meaningful.
Distributed spraying looks across IPs and requires the username lists to *partition* (low
overlap), which separates coordinated campaigns from thousands of unrelated bots all trying
`123456`.

### Clustering
HDBSCAN suits campaign discovery: the number of clusters is unknown, cluster sizes differ by
orders of magnitude, and one-off attackers should remain noise rather than be forced into a group.
Each cluster is described automatically (archetype from median behaviour, most distinctive
features, shared rule findings). DBSCAN is available as a simpler, more predictable alternative.

### Findings model
Every finding carries severity, confidence, ATT&CK technique, involved IPs, a plain-English
explanation, evidence event IDs (capped) and structured details. IDs are deterministic hashes, so
re-running detection is idempotent and dashboard links stay stable. Detection is a full recompute
over the selected window, which keeps the logic simple and correct at single-honeypot scale.

### Evaluation
Evaluation is per IP and per category against a labels file. It is deliberately framed as a
regression check: without independent, real-world ground truth, precision and recall describe
agreement with labels, not field performance. The included fixture is small and clean on purpose.

## 5. Output and privacy
Reports are self-contained (inline CSS and SVG, no JavaScript or external resources) so they can
be archived and e-mailed safely. Anonymisation (mask or keyed hash) is applied *before* rendering
- to tables, explanations, URLs and commands containing IPs - and passwords are masked. STIX
exports exclude credentials unless explicitly requested.

The dashboard uses one set of design tokens (`dashboard/theme.py`) for its CSS, Plotly charts and
the generated Streamlit theme. Light is the default and dark is available (`dashboard.theme`).
Tests check that text and severity colours meet WCAG AA contrast. Severity is always shown as a
label as well as a colour. The UI uses Streamlit's bundled fonts, so it makes no requests to font
CDNs. The "Anonymise for screenshots" switch masks IPs and passwords in every view, including the
custom HTML cards, which escape attacker-controlled text before rendering.

## 6. Deployment architecture
Three containers with different exposure:

| Container | Exposure | Contents | Network |
|---|---|---|---|
| sensors | internet | core + asyncssh only | bridge, egress dropped in `DOCKER-USER` |
| engine | none | pandas, sklearn, SQLite | `network_mode: none` |
| dashboard | 127.0.0.1 only | Streamlit, read-only DB access | bridge, egress dropped |

All run as uid 10001 with read-only root filesystems, no capabilities, no-new-privileges,
pids/memory/CPU limits and a small `noexec` tmpfs. Docker cannot publish ports from an
`internal` network, hence host-level egress rules. The real `sshd` moves to a high port with
key-only authentication; the dashboard is reached through an SSH tunnel.

**Supply chain.** Direct dependencies are pinned in `pyproject.toml`; the images install the
full transitive set from `requirements/*.lock`, generated with `uv pip compile --universal
--generate-hashes` and installed with `pip --require-hashes`, so a build either reproduces the
exact tested set or fails - a tampered or substituted package cannot slip in. The runtime stage
installs offline from wheels built in the build stage, base images are pinned to a patch
release, and Dependabot proposes updates (`make lock` regenerates the hashes).

## 7. Threat model of the honeypot itself

**Assets:** the host (and the cloud account behind it), the operator's admin credentials, the
collected data (personal data and possibly real victims' leaked credentials), and the operator's
reputation and provider relationship.

**Adversaries:** opportunistic bots (the expected traffic), honeypot-aware scanners, and a
motivated attacker who realises it is a honeypot and targets the operator or the data.

| Threat | Mitigation | Residual risk |
|---|---|---|
| Code execution via the fake shell | No exec/process/network APIs in the sensor package (enforced by tests); scripted handlers only | Bugs in Python, asyncssh or OpenSSL; mitigated by containment below |
| Sensor RCE via a parser bug | Bounded parsers, unprivileged uid, read-only rootfs, no capabilities, minimal image, egress blocked | Container escape via a kernel bug - keep the host patched, treat the VPS as disposable |
| Using the honeypot to attack others | Forwarding refused, no outbound sockets in code, egress DROP + logging at the host | None known; egress log hits signal compromise |
| Resource exhaustion / log flooding | Admission control, rate limits, caps, rotation with bounded retention, payload quota | A large DDoS can still saturate the VPS link (provider's problem; nothing of value is lost) |
| Hosting malware | Payloads gzipped, hashed, 0400, quota-capped, never executed; downloads are faked, never fetched | Stored blobs may trigger provider AV scans - disable capture if needed |
| Pivot to the operator | Separate cloud account, admin sshd on a high port with keys only, AllowUsers, no secrets on the box | Compromise of the operator's laptop is out of scope |
| Terminal / log injection | ASCII-only JSON logs; dashboard and reports escape all output | - |
| Dashboard exposure | Bound to 127.0.0.1, reached via SSH tunnel, read-only DB | - |
| Detection of the honeypot | Realistic persona, stable host keys, plausible output | Unavoidable for low interaction; it limits data quality, not safety |
| Data leakage | Volumes root/uid-owned, backups 0600, anonymisation for anything shared | Operator discipline when publishing |
| Legal / ToS exposure | Deployment guide and SECURITY.md checklists | Jurisdiction-specific - get advice if unsure |

## 8. What would change at scale
A log shipper (Vector/Fluent Bit) from many sensors to a central collector, PostgreSQL (or
ClickHouse) instead of SQLite, incremental detection over new sessions instead of full
recomputation, a model registry for the ML components, and a labelled evaluation set curated from
analyst feedback in the dashboard.
