# honeyintel - Honeypot Threat Intelligence Platform

[![CI](https://github.com/princlahi/honeyintel/actions/workflows/ci.yml/badge.svg)](https://github.com/princlahi/honeyintel/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.12%20%7C%203.13-blue)
![License](https://img.shields.io/badge/license-MIT-green)

A low-interaction honeypot that collects real attack data from the internet, plus a detection and
analysis engine that turns it into **explained findings mapped to MITRE ATT&CK**, behavioural
**campaigns**, **STIX 2.1 / CSV indicators**, a **Streamlit dashboard** and **self-contained HTML /
Markdown threat reports**.

![honeyintel dashboard showing the first 11 hours of a live deployment (IP addresses pseudonymised)](docs/img/dashboard-overview.png)

<sub>Live data from the first 11 hours online - 114,934 events from 120 IPs in 34 countries. IP addresses
are replaced by keyed pseudonyms. More in [Findings from a real deployment](#findings-from-a-real-deployment).</sub>

> [!WARNING]
> Passive and defensive only. The sensors **never execute anything**, never download or run
> payloads, never connect out and never touch attackers back. Deploy only on infrastructure you
> own or are permitted to use, never on a home network or a machine with anything valuable on it,
> and read [`SECURITY.md`](SECURITY.md) (risks, legal and ethics) and
> [`deploy/DEPLOYMENT.md`](deploy/DEPLOYMENT.md) first.

## Highlights

* **Three sensors on one fake-shell engine** - SSH (asyncssh; logs passwords, public keys, client
  version, **HASSH**, refused port-forward attempts), HTTP (decoy portal, `/admin`, `/wp-login.php`,
  `/phpmyadmin`, `/.env`, `/.git/config`) and Telnet. A small fraction of logins "succeeds" into a
  scripted shell that pattern-matches ~170 command names against an in-memory filesystem.
* **Safety you can test** - an AST scan proves the sensor package imports no process, exec or
  network-client APIs, and runtime tripwires prove shell input never reaches the OS.
  Every read is size-capped and time-limited; every sensor is rate-limited per IP.
* **Honeytoken** - the decoy `.env` contains a unique password. If it is ever used to log in, a
  *critical*, near-zero-false-positive finding links the IP that stole it to the IP that replayed it.
* **18 rule detectors + ML** - brute force / spraying / stuffing as mutually exclusive attack
  *shapes*, distributed spraying across IPs, scanning, web exploits (incl. de-obfuscated Log4Shell
  and 28 known-vulnerability probe paths, 23 with CVE IDs), post-login discovery / download-and-execute / persistence /
  cryptominers / defense evasion / proxy abuse, known-bot fingerprints; Isolation Forest anomalies
  with per-feature explanations; HDBSCAN campaigns with automatic descriptions.
* **Every finding is explainable** - severity, confidence, ATT&CK technique, involved IPs, a
  plain-English reason and the evidence event IDs.
* **Robust ingestion** - streaming + batched, idempotent, incremental, gzip-aware, malformed lines
  quarantined, SQLite lock retries; also ingests **Cowrie** logs.
* **Hardened deployment** - three containers (internet-facing sensors without any analysis
  dependencies; engine with `network_mode: none`; dashboard on `127.0.0.1` only), read-only root
  filesystems, no capabilities, unprivileged user, egress blocked in `DOCKER-USER`; images
  install third-party packages from **hash-locked** requirement files (reproducible builds,
  tamper-evident dependencies).
* **Privacy controls** - one switch anonymises IPs (`203.0.113.x` or keyed pseudonyms) and masks
  passwords in reports, exports and dashboard screenshots.

## Architecture

```mermaid
flowchart LR
    subgraph Internet
        A[Attackers / bots / scanners]
    end
    subgraph Sensors["sensors container (internet-facing, no analysis deps)"]
        SSH["Fake SSH :22<br/>asyncssh + HASSH"]
        HTTP["Fake HTTP :80<br/>bounded parser + honeytoken"]
        TEL["Fake Telnet :23"]
        SHELL["Fake shell<br/>(scripted, never executes)"]
        LIM["Rate limits / caps / timeouts"]
        LOG[("JSONL events<br/>size-rotated")]
        PAY[("Inert payload blobs<br/>gzip, SHA-256, capped")]
    end
    subgraph Engine["engine container (network_mode: none)"]
        ING["Ingest<br/>stream, batch, idempotent,<br/>quarantine, Cowrie mapper"]
        DB[("SQLite (WAL)")]
        SES["Session reconstruction"]
        ENR["Enrichment<br/>GeoLite2 or DB-IP / ASN / hosting tags"]
        RUL["18 rules -> ATT&CK"]
        ML["Isolation Forest + HDBSCAN"]
        IOC["Indicators<br/>CSV / STIX 2.1"]
        REP["HTML / Markdown reports"]
    end
    subgraph Dash["dashboard container (127.0.0.1:8501)"]
        UI["Streamlit dashboard"]
    end
    Analyst(("Analyst via<br/>SSH tunnel"))

    A --> SSH & HTTP & TEL
    SSH & TEL --> SHELL
    SSH & HTTP & TEL --- LIM
    SSH & HTTP & TEL & SHELL --> LOG
    SHELL & HTTP --> PAY
    LOG --> ING --> DB
    DB --> SES --> ENR --> RUL --> ML
    RUL & ML --> DB
    DB --> IOC & REP
    DB --> UI
    Analyst --> UI
```

## Quick start (local, nothing exposed)

```bash
git clone https://github.com/princlahi/honeyintel.git && cd honeyintel
./scripts/demo.sh            # Windows: .\scripts\demo.ps1     (or: make demo)
```

This creates `.venv`, installs everything, and starts the **live local demo**: all three sensors
on `127.0.0.1` (SSH 2222, HTTP 8080, Telnet 2323), the analysis loop every 30 s and the dashboard
on <http://127.0.0.1:8501>. Poke it from another terminal and watch findings appear:

```bash
ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -p 2222 root@127.0.0.1
curl http://127.0.0.1:8080/.env
telnet 127.0.0.1 2323
```

For a real deployment on a VPS follow [`deploy/DEPLOYMENT.md`](deploy/DEPLOYMENT.md). On a **free-tier**
server (1 GB RAM) run only the sensors there (`docker-compose.sensors.yml`) and analyse on your own PC:
`.\scripts\pull-logs.ps1 -Dashboard` downloads new logs over SSH and runs ingest, detect, a report and
the dashboard locally (section 13 of the guide).

## Install

Python 3.12+.

```bash
python -m venv .venv && . .venv/bin/activate     # Windows: .venv\Scripts\activate
pip install -e ".[all]"        # sensors + engine + dashboard
pip install -e ".[dev]"        # + pytest, pytest-cov, ruff
pip install ".[sensors]"       # sensor host only (no pandas/sklearn/streamlit)
```

Dependencies are pinned exactly in `pyproject.toml` and split into extras so the internet-facing
sensor image stays minimal.

## Usage

| Command | What it does |
|---|---|
| `honeyintel sensors start [--only ssh,http]` | run the sensors |
| `honeyintel sensors health` | exit 0 if the sensors wrote a recent heartbeat (Docker healthcheck) |
| `honeyintel ingest [--source PATH]` | load native or Cowrie JSONL (files or directory, `.gz` too) |
| `honeyintel detect [--since --until --no-ml]` | sessions, enrichment, rules, ML, indicators |
| `honeyintel report [--days N \| --since --until] [--anonymize] [--format html\|md\|both]` | threat report |
| `honeyintel iocs --format csv\|stix [--anonymize] [--include-credentials/--no-credentials]` | indicator export |
| `honeyintel evaluate --labels labels.json [--out DIR]` | precision / recall / FPR per category |
| `honeyintel pipeline [--once] [--interval 600]` | ingest + detect + report loop (engine container) |
| `honeyintel dashboard` | Streamlit on 127.0.0.1 |
| `honeyintel demo` | live local demo (see above) |
| `honeyintel config show` | effective configuration |

Global options: `--config FILE` (or `HONEYINTEL_CONFIG`, or `./honeyintel.yaml`), `--data-dir DIR`
(or `HONEYINTEL_DATA_DIR`), `--log-level`. Every setting is documented with its default in
[`config/honeyintel.example.yaml`](config/honeyintel.example.yaml) (a test keeps it in sync).

## Example output

Real output from the regression fixture in `tests/conftest.py` (35 documentation-range IPs with
benign-content behaviour), produced by `ingest`, `detect` and `evaluate`:

```text
$ honeyintel ingest
files=1 skipped=0 lines=635 inserted=635 duplicates=0 malformed=0 (0.047s)
$ honeyintel detect
events=635 ips=35 findings=46 campaigns=6 anomalies=2 indicators=103 (0.8s)
by severity: critical=1, info=1, low=25, medium=19
```

Findings explain themselves:

```text
[CRITICAL] Honeytoken credential harvested and replayed (T1552.001, confidence 0.95)
  The decoy password served only in /.env was downloaded by 203.0.113.10 and later used to
  authenticate against ssh by 203.0.113.11 (1 attempt(s)). The value exists nowhere else, so this
  proves credentials were harvested from exposed files and replayed - likely shared between
  attacker infrastructure.

[MEDIUM] Distributed SSH password spraying (3 IPs) (T1110.003, confidence 0.75)
  3 IPs used the same password 'Shared!1' as their main password against 15 different usernames,
  and the username lists barely overlap (partition score 1.00). The accounts were divided between
  hosts - a coordinated, distributed password spray designed to evade per-IP thresholds.

[MEDIUM] Behavioural anomaly (Isolation Forest) (T1082, confidence 0.95)
  The Isolation Forest placed 203.0.113.20 among the most unusual attackers (anomaly score 0.90).
  It differs most from the typical attacker in: shell commands = 6 (far above the typical 0);
  distinct shell commands = 6 (far above the typical 0); command diversity (distinct/total) = 1
  (far above the typical 0). Rule findings for this IP: File and directory discovery, ...
```

Campaigns are described automatically:

```text
#1 SSH/Telnet brute-forcers (8 IPs): about 18.5 login attempts, 0 shell commands and 0 HTTP
   requests per IP (medians). Distinctive traits: passwords per username high (median 18.5) ...
   Shared findings: SSH password guessing (100%), Known bot library: Go x/crypto/ssh client
   (100%), Shared SSH tooling across 8 IPs (100%).
```

```text
$ honeyintel evaluate --labels labels.json
| Category            | Support | TP | FP | FN | Precision | Recall | FPR   | F1   |
| bruteforce          | 8       | 8  | 0  | 0  | 1.00      | 1.00   | 0.000 | 1.00 |
| password_spraying   | 6       | 6  | 0  | 0  | 1.00      | 1.00   | 0.000 | 1.00 |
| recon               | 7       | 7  | 0  | 0  | 1.00      | 1.00   | 0.000 | 1.00 |
| ...
```

A complete report generated from the same fixture with `--anonymize` is committed as
[`docs/sample-report/sample-report.html`](docs/sample-report/sample-report.html)
([Markdown version](docs/sample-report/sample-report.md)).

> These perfect scores come from a **small, clean regression fixture** whose labels were written
> alongside the rules. They prove the rules do what they claim; they say nothing about real-world
> accuracy. Real traffic is noisier - see [Limitations](#limitations).

## Detections

| Rule | ATT&CK | Category | What it catches and why |
|---|---|---|---|
| `CRED_BRUTE_FORCE` | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | bruteforce | Many passwords tried against the same few accounts (>= 10 attempts and > 2 passwords per username) on SSH, Telnet or a web login form. Classic dictionary attack. |
| `CRED_PASSWORD_SPRAY` | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) | password_spraying | Few passwords tried across many usernames (>= 8 usernames, passwords/usernames <= 0.34) - designed to stay under per-account lockout thresholds. |
| `CRED_STUFFING` | [T1110.004](https://attack.mitre.org/techniques/T1110/004/) | credential_stuffing | Many distinct username:password pairs with roughly one password per username (>= 8 usernames, >= 8 passwords, <= 2 passwords per username) - replay of a combo list from breaches. |
| `CRED_DISTRIBUTED_SPRAY` | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) | password_spraying | One password that is the main password of >= 3 IPs which split >= 10 usernames between them with little overlap - a coordinated, low-and-slow spray from many hosts. |
| `HONEYTOKEN_REUSE` | [T1552.001](https://attack.mitre.org/techniques/T1552/001/) | honeytoken | The unique password embedded in the decoy /.env or /.git/config was later used to log in - proof the actor harvested credentials from files and replayed them. Near-zero false positives. |
| `RECON_SERVICE_SCAN` | [T1595.001](https://attack.mitre.org/techniques/T1595/001/) | recon | One IP touching >= 3 honeypot ports, or opening >= 3 connections that never authenticate or send a request (banner grabbing) - sweeping address space for exposed services. |
| `RECON_WEB_WORDLIST` | [T1595.003](https://attack.mitre.org/techniques/T1595/003/) | recon | One IP requesting >= 15 distinct paths with >= 60% error responses - brute-forcing directory and file names from a wordlist (gobuster, dirbuster, ffuf...). |
| `RECON_SENSITIVE_FILES` | [T1595.003](https://attack.mitre.org/techniques/T1595/003/) | recon | Requests for files that commonly leak secrets (/.env, /.git/config, backups, credentials, phpinfo, server-status) - hunting for exposed credentials and configuration. |
| `WEB_EXPLOIT` | [T1190](https://attack.mitre.org/techniques/T1190/) | web_exploit | Exploit payloads in HTTP requests: Log4Shell (incl. obfuscated lookups), known-CVE probe paths (PHPUnit, ThinkPHP, GPON, F5, Fortinet, Confluence...), command/code injection, SQLi, path traversal and XSS strings. One finding per IP and attack family. |
| `POST_DISCOVERY` | [T1082](https://attack.mitre.org/techniques/T1082/), [T1083](https://attack.mitre.org/techniques/T1083/), [T1033](https://attack.mitre.org/techniques/T1033/), [T1057](https://attack.mitre.org/techniques/T1057/), [T1016](https://attack.mitre.org/techniques/T1016/), [T1049](https://attack.mitre.org/techniques/T1049/), [T1087.001](https://attack.mitre.org/techniques/T1087/001/) | discovery | System, file, user, process and network discovery commands typed in the fake shell (uname, cat /proc/cpuinfo, ls, whoami, ps, ifconfig, cat /etc/passwd...). One finding per IP and technique. |
| `POST_INGRESS_TOOL` | [T1105](https://attack.mitre.org/techniques/T1105/) | ingress_tool_transfer | wget/curl/tftp/ftpget (incl. busybox) fetching a remote file in the fake shell; severity rises when it is followed by chmod +x, ./file or \| sh (download-and-execute). URLs are recorded, never fetched. |
| `POST_PERSISTENCE` | [T1098.004](https://attack.mitre.org/techniques/T1098/004/), [T1053.003](https://attack.mitre.org/techniques/T1053/003/), [T1098](https://attack.mitre.org/techniques/T1098/), [T1136.001](https://attack.mitre.org/techniques/T1136/001/), [T1543.002](https://attack.mitre.org/techniques/T1543/002/), [T1037.004](https://attack.mitre.org/techniques/T1037/004/), [T1546.004](https://attack.mitre.org/techniques/T1546/004/) | persistence | authorized_keys edits, crontab/cron.d jobs, password changes, new accounts, systemd units, rc scripts and shell profile edits made in the fake shell. |
| `POST_CRYPTOMINER` | [T1496](https://attack.mitre.org/techniques/T1496/) | cryptominer | Miner binaries/pools/flags in shell input (xmrig, stratum+tcp://, --donate-level, pool domains, Monero wallets, kinsing/kdevtmpfsi); CPU/GPU profiling raises confidence. |
| `POST_DEFENSE_EVASION` | [T1070.003](https://attack.mitre.org/techniques/T1070/003/), [T1562.004](https://attack.mitre.org/techniques/T1562/004/), [T1562.001](https://attack.mitre.org/techniques/T1562/001/) | defense_evasion | History clearing (history -c, unset HISTFILE), firewall flushing/disabling, SELinux/AppArmor/auditd disabling. |
| `SSH_PROXY_ABUSE` | [T1090](https://attack.mitre.org/techniques/T1090/) | proxy_abuse | direct-tcpip / tcpip-forward requests after login - trying to use the honeypot as a proxy (spam relays, credential stuffing via SOCKS). Always refused. |
| `KNOWN_BOT_FINGERPRINT` | [T1595.001](https://attack.mitre.org/techniques/T1595/001/), [T1595.002](https://attack.mitre.org/techniques/T1595/002/), [T1595.003](https://attack.mitre.org/techniques/T1595/003/), [T1190](https://attack.mitre.org/techniques/T1190/), [T1110](https://attack.mitre.org/techniques/T1110/), [T1584.005](https://attack.mitre.org/techniques/T1584/005/) | known_bot | User agents (masscan, zgrab, Nuclei, Nikto, sqlmap, gobuster, 'Hello, world' Mirai variants...), SSH client strings (Go, libssh, paramiko, ZGrab), Mirai busybox checks and user-supplied HASSH/regex fingerprints. |
| `KNOWN_BOT_WORDLIST` | [T1584.005](https://attack.mitre.org/techniques/T1584/005/) | known_bot | >= 4 of an IP's login pairs come from Mirai's hard-coded IoT default credential list (at least one IoT-specific pair such as root:xc3511) and make up >= 50% of its attempts. |
| `HASSH_SHARED_TOOLING` | [T1584.005](https://attack.mitre.org/techniques/T1584/005/) | campaign | The same HASSH client fingerprint used by >= 5 IPs that all attempted logins (stock OpenSSH clients excluded) - one tool running on many hosts, i.e. a botnet / campaign. |
| `ML_ANOMALY` | technique of the IP's most severe rule finding, else its dominant behaviour (T1110 / T1059.004 / T1595) | anomalous | Isolation Forest over 26 behavioural features flags attackers unlike the background noise; each finding lists the 3 features that deviate most. |

All thresholds live under `engine.rules` in the config. Add your own fingerprints (e.g. HASSH
values from published threat-intel feeds) with `engine.rules.extra_fingerprints_file`.

### Machine learning

* **Features** (per IP, aggregating per-session values): connection/session counts, ports and
  services touched, empty connections, login attempts and success rate, distinct
  usernames/passwords, passwords per username, attempts per minute, timing irregularity (CV of
  inter-attempt gaps), commands and command diversity, command timing, payload URLs, HTTP
  requests/paths/error ratio, session durations and active span. Behaviour only - never the IP or
  country.
* **Isolation Forest** ranks attackers by how easily they are isolated from the bulk of automated
  noise; the top `contamination` share becomes `ML_ANOMALY` findings with robust z-score
  explanations.
* **HDBSCAN** (or DBSCAN) groups IPs into campaigns; each cluster gets an archetype label, its most
  distinctive features and the rule findings its members share. A PCA projection drives the
  dashboard scatter plot.

### Indicators

`honeyintel iocs` exports deduplicated attacker IPs, payload URLs (recorded, never fetched),
SHA-256 hashes of captured payloads, HASSH fingerprints and credential pairs. STIX 2.1 bundles
contain an `identity`, one `indicator` per IOC (deterministic UUIDv5 IDs), `attack-pattern`
objects with MITRE external references, `indicates` relationships and a `report`. Credentials are
**excluded from STIX by default** (attacker combo lists can contain real victims' passwords); IPs
seen only from research scanners are typed `anomalous-activity` rather than `malicious-activity`.

## Project layout

```
src/honeyintel/
  sensors/    ssh.py web.py telnet.py fakeshell.py fakefs.py hassh.py limits.py eventlog.py payloads.py runner.py
  engine/     ingest.py normalize.py sessions.py enrich.py detect.py indicators.py attack.py findings.py
              rules/ (credentials, recon, web, shell, fingerprints)   ml/ (features, anomaly, clustering)
  reporting/  report.py stats.py anonymize.py charts.py templates/
  dashboard/  app.py (Streamlit UI)  data.py (tested data layer)  theme.py (design tokens)  charts.py
  cli.py config.py schema.py evaluate.py
tests/        203 tests: safety, live sensors over loopback, ingest edge cases, rules, ML, exports, CLI, dashboard
docker/  docker-compose.yml  docker-compose.sensors.yml (free tier)  requirements/ (hash-locked deps)  docs/
scripts/ demo.sh/.ps1 (local demo)  pull-logs.sh/.ps1 (download + analyse logs from a sensors-only server)
deploy/  (guide, hardening, egress block, log export, maintenance, systemd, logrotate)
```

## Testing

```bash
make test        # pytest with an 80% coverage gate (currently ~88%)
make lint        # ruff check + ruff format --check + shellcheck + hadolint
make lock        # regenerate the hash-locked image requirements after changing pins
```

The suite drives the real sensors with real SSH/Telnet/HTTP clients on loopback, proves the fake
shell cannot reach the OS (static AST scan + runtime tripwires + canary files), exercises
ingestion edge cases (malformed / partial / oversized lines, gzip, rotation, concurrent database
locks), every rule family, ML, STIX structure, reports, anonymisation, the CLI and the dashboard
(headless Streamlit `AppTest`). CI runs it on Python 3.12 and 3.13, plus ruff, ShellCheck,
hadolint and a Docker build with a hardened smoke run; Dependabot proposes weekly updates and
`.pre-commit-config.yaml` runs the same checks before each commit.

## Findings from a real deployment

The first 11 hours online: 13 Oct 2026, 00:59 - 12:22 UTC. One AWS EC2 `t3.micro` in eu-north-1
ran only the sensors ([free-tier layout](deploy/DEPLOYMENT.md#13-free-tier-option-sensors-on-the-server-analysis-on-your-pc));
logs were pulled to a separate PC every 3 hours and analysed there. Screenshots replace every IP
address with a keyed pseudonym, and no credentials or payload URLs are published.

| | |
|---|---|
| Deployment | AWS EC2 `t3.micro`, eu-north-1, sensors only, 11.4 hours |
| Sensors | SSH :22, HTTP :80, Telnet :23 |
| Events / unique IPs / countries | 114,934 / 120 / 34 |
| Time to first attack | **21 seconds** after the sensors started (a Telnet bot) |
| Fake-shell logins / commands | 3,979 / 71,665 (none executed) |
| Outbound connections attempted from the sensor container | 0 |

**Top observations**

1. **Telnet IoT botnets dominate.** 99.6% of all events arrived on Telnet. 26 IPs ran the
   Mirai-family `busybox` check right after "logging in", and 4 more worked through Mirai's
   hard-coded IoT default-password list. `root` (3,802 attempts) and `admin` (747) were by far
   the most tried usernames.
2. **A few bots make most of the noise.** The 3 busiest IPs produced 87% of all events. The
   Isolation Forest flagged 6 IPs, all persistent bots active for hours instead of the usual
   seconds - one reconnected 4,549 times in under five hours.
3. **Download-and-execute after login.** 13 IPs tried to fetch and run a payload from the fake
   shell (T1105). The URLs were recorded and never fetched. One bot tried to flush the
   firewall first (T1562.004).
4. **Web exploitation is opportunistic and old.** Probes matched CVE-2015-2051 (D-Link HNAP),
   CVE-2017-9841 (PHPUnit `eval-stdin.php`), CVE-2018-20062 (ThinkPHP) and CVE-2021-41773
   (Apache path traversal), alongside command injection and `/.env` secret probing. ZGrab,
   Censys and internet-measurement.com scanners were labelled as research traffic.
5. **Rented servers and home routers.** 21% of the IPs belong to hosting and cloud providers
   (Google Cloud and Microsoft are the largest). Most others sit in ISP ranges such as Korea
   Telecom and Chinanet, consistent with infected routers and cameras.

**ATT&CK coverage and campaigns.** 10 techniques across 7 tactics. The most widespread were
botnet infrastructure (T1584.005, 29 IPs), IP-block scanning (T1595.001, 17 IPs), ingress tool
transfer (T1105, 13 IPs) and password guessing (T1110.001, 8 IPs). HDBSCAN found 14 campaigns;
the largest groups were bots running scripted shell commands after login (16 IPs), slower
human-paced shell sessions (8), port/banner scanners (7) and malware droppers (7). The
honeytoken was not replayed in this window.

<p>
<img src="docs/img/dashboard-attack-matrix.png" width="49%" alt="ATT&CK coverage matrix from the live deployment">
<img src="docs/img/dashboard-campaigns.png" width="49%" alt="Behavioural campaign map from the live deployment">
</p>

![Findings table from the live deployment, highest severity first (IP addresses pseudonymised)](docs/img/dashboard-findings.png)

**Lessons for defenders**

* Never expose Telnet, and change default credentials on every IoT device - almost all of this
  traffic is automated guessing of factory passwords.
* Block outbound connections from devices and servers that do not need them: every
  download-and-execute attempt here depended on fetching a second stage.
* Patch or retire old web stacks. Scanners still probe for vulnerabilities from 2015 to 2021
  within hours of a new IP appearing.

## Limitations

* **Low interaction by design.** The fake shell recognises ~170 command names and fakes downloads, so
  careful attackers notice quickly; post-login behaviour beyond the first scripted steps is
  under-observed. No real payloads are retrieved, so malware analysis is limited to URLs and
  hashes of data typed into the session.
* **Fingerprinting.** Static banners, a fixed persona and canned output can be fingerprinted by
  honeypot-aware scanners; rotate the persona (`sensors.shell`, `server_version`) per deployment.
* **No TLS / HTTPS sensor** and no other protocols (RDP, SMB, databases, IoT ports).
* **Rules are thresholds.** They were tuned on a small regression fixture, not on labelled
  real-world traffic; expect both misses and noise. Per-IP aggregation over the analysed window
  can merge separate campaigns from the same IP.
* **ML is unsupervised** - anomalies are "unusual", not "malicious", and need analyst review;
  clusters depend on `min_cluster_size` and the mix of traffic.
* **No synthetic data generator.** Demo mode is live and local; evaluation needs a labels file
  you create for your own data.
* **Attribution is not possible** from honeypot data: many sources are compromised or rented
  machines, and GeoIP is approximate.
* **Single-node SQLite.** Fine for one honeypot and millions of events; large fleets need a
  server database and a log shipper.

## Roadmap

* HTTPS sensor with a realistic certificate; more services (Redis, MySQL, RDP banner, IoT web UIs).
* Medium-interaction option inside a disposable micro-VM for richer post-login data.
* Multi-sensor fleet: ship JSONL to a central collector (Vector/Fluent Bit) and PostgreSQL.
* Payload enrichment: offline YARA over captured blobs; hash reputation via imported feeds.
* Sigma rule export for the post-login detections; MISP and TAXII publishing.
* Labelled real-world evaluation set and per-rule threshold tuning.
* Persona randomisation per deployment to resist honeypot fingerprinting.

## Documentation

* [`DESIGN.md`](DESIGN.md) - design decisions, trade-offs and the honeypot's own threat model
* [`SECURITY.md`](SECURITY.md) - risks and mitigations, legal and ethics
* [`deploy/DEPLOYMENT.md`](deploy/DEPLOYMENT.md) - step-by-step VPS deployment

## License

MIT - see [`LICENSE`](LICENSE).
