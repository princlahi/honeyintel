# Honeypot Threat Intelligence Report

**Independent honeypot research** · Period: **2026-10-01 08:00 UTC** to **2026-10-01 19:05 UTC** · Generated 2026-10-12 19:30 UTC by honeyintel 1.0.0

> IP addresses anonymised (mask); passwords masked.

## Executive summary

Between 2026-10-01 08:00 UTC and 2026-10-01 19:05 UTC the honeypot sensors (SSH (493 events), HTTP (134 events), TELNET (8 events)) recorded 635 events from 35 unique source IPs. Attackers made 247 login attempts; 3 were allowed into the fake shell, where 12 commands were typed. The web decoy received 42 HTTP requests.

The detection engine produced 46 findings (1 critical, 0 high, 19 medium) covering 14 MITRE ATT&CK techniques. The most widespread were: T1110 Brute Force (8 IPs), T1584.005 Compromise Infrastructure: Botnet (8 IPs), T1110.001 Brute Force: Password Guessing (8 IPs).

Notable: a credential that existed only in the decoy /.env file was harvested and replayed against the login services - direct evidence of automated secret harvesting.

Behavioural clustering grouped attackers into 6 campaigns; the largest is 'SSH/Telnet brute-forcers' with 8 IPs. The Isolation Forest flagged 2 attacker(s) whose behaviour differs markedly from the automated background noise.

## Key statistics

| Metric | Value |
|---|---:|
| Events | 635 |
| Unique source IPs | 35 |
| Countries | 0 |
| Attacker sessions | 35 |
| Login attempts | 247 |
| Fake-shell logins | 3 |
| Shell commands | 12 |
| HTTP requests | 42 |
| Findings | 46 (critical 1, high 0, medium 19, low 25, info 1) |
| ATT&CK techniques | 14 |

## Attack sources

| Country | IPs | Events |
|---|---:|---:|
| Private/Reserved | 35 | 635 |


## Credentials

| Username | Password | Attempts | IPs |
|---|---|---:|---:|
| `root` | `p*0` | 8 | 8 |
| `root` | `p*1` | 8 | 8 |
| `root` | `p**0` | 8 | 8 |
| `root` | `p**1` | 8 | 8 |
| `root` | `p**2` | 8 | 8 |
| `root` | `p**3` | 8 | 8 |
| `root` | `p**4` | 8 | 8 |
| `root` | `p*2` | 8 | 8 |
| `root` | `p*3` | 8 | 8 |
| `root` | `p*4` | 8 | 8 |

## What attackers targeted

| HTTP path | Requests | IPs |
|---|---:|---:|
| `/page9` | 2 | 2 |
| `/page8` | 2 | 2 |
| `/page7` | 2 | 2 |
| `/page6` | 2 | 2 |
| `/page5` | 2 | 2 |
| `/page4` | 2 | 2 |
| `/page3` | 2 | 2 |
| `/page2` | 2 | 2 |
| `/page19` | 2 | 2 |
| `/page18` | 2 | 2 |

| Shell command | Times | IPs |
|---|---:|---:|
| `whoami` | 2 | 2 |
| `uname -a` | 2 | 2 |
| `ps aux` | 2 | 2 |
| `ls -la` | 2 | 2 |
| `ifconfig` | 2 | 2 |
| `cat /proc/cpuinfo` | 2 | 2 |

## Notable attackers

| IP | Country | Network | Events | Max severity | Techniques | Campaign |
|---|---|---|---:|---|---|---|
| `203.0.113.x` | Private/Reserved | - | 11 | medium | T1016, T1033, T1057, T1082, T1083 | unclustered |
| `203.0.113.x` | Private/Reserved | - | 11 | medium | T1016, T1033, T1057, T1082, T1083 | unclustered |
| `203.0.113.x` | Private/Reserved | - | 4 | critical | T1552.001 | Low-volume login probes |
| `192.0.2.x` | Private/Reserved | - | 27 | medium | T1110, T1110.001, T1584.005 | SSH/Telnet brute-forcers |
| `192.0.2.x` | Private/Reserved | - | 42 | medium | T1110, T1110.001 | SSH/Telnet brute-forcers |
| `192.0.2.x` | Private/Reserved | - | 41 | medium | T1110, T1110.001 | SSH/Telnet brute-forcers |
| `192.0.2.x` | Private/Reserved | - | 36 | medium | T1110, T1110.001 | SSH/Telnet brute-forcers |
| `192.0.2.x` | Private/Reserved | - | 35 | medium | T1110, T1110.001 | SSH/Telnet brute-forcers |
| `192.0.2.x` | Private/Reserved | - | 34 | medium | T1110, T1110.001 | SSH/Telnet brute-forcers |
| `192.0.2.x` | Private/Reserved | - | 33 | medium | T1110, T1110.001 | SSH/Telnet brute-forcers |

## MITRE ATT&CK coverage

| Tactic | Technique | Findings | IPs | Max severity |
|---|---|---:|---:|---|
| Reconnaissance | [T1595.001](https://attack.mitre.org/techniques/T1595/001/) Active Scanning: Scanning IP Blocks | 5 | 5 | low |
| Reconnaissance | [T1595.003](https://attack.mitre.org/techniques/T1595/003/) Active Scanning: Wordlist Scanning | 3 | 3 | medium |
| Resource Development | [T1584.005](https://attack.mitre.org/techniques/T1584/005/) Compromise Infrastructure: Botnet | 1 | 8 | low |
| Credential Access | [T1110](https://attack.mitre.org/techniques/T1110/) Brute Force | 8 | 8 | low |
| Credential Access | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) Brute Force: Password Guessing | 8 | 8 | medium |
| Credential Access | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) Brute Force: Password Spraying | 4 | 6 | medium |
| Credential Access | [T1110.004](https://attack.mitre.org/techniques/T1110/004/) Brute Force: Credential Stuffing | 3 | 3 | medium |
| Credential Access | [T1552.001](https://attack.mitre.org/techniques/T1552/001/) Unsecured Credentials: Credentials In Files | 1 | 2 | critical |
| Discovery | [T1082](https://attack.mitre.org/techniques/T1082/) System Information Discovery | 4 | 2 | medium |
| Discovery | [T1016](https://attack.mitre.org/techniques/T1016/) System Network Configuration Discovery | 2 | 2 | low |
| Discovery | [T1033](https://attack.mitre.org/techniques/T1033/) System Owner/User Discovery | 2 | 2 | low |
| Discovery | [T1057](https://attack.mitre.org/techniques/T1057/) Process Discovery | 2 | 2 | low |
| Discovery | [T1083](https://attack.mitre.org/techniques/T1083/) File and Directory Discovery | 2 | 2 | low |
| Command and Control | [T1090](https://attack.mitre.org/techniques/T1090/) Proxy | 1 | 1 | medium |

## Findings (highest severity first)

### [CRITICAL] Honeytoken credential harvested and replayed

*T1552.001 Unsecured Credentials: Credentials In Files · Credential Access · confidence 95% · rule · first seen 2026-10-01 16:00 UTC · `203.0.113.x, 203.0.113.x`*

The decoy password served only in /.env was downloaded by 203.0.113.x and later used to authenticate against ssh by 203.0.113.x (1 attempt(s)). The value exists nowhere else, so this proves credentials were harvested from exposed files and replayed - likely shared between attacker infrastructure.

### [MEDIUM] Behavioural anomaly (Isolation Forest)

*T1082 System Information Discovery · Discovery · confidence 100% · ml · first seen 2026-10-01 17:20 UTC · `203.0.113.x`*

The Isolation Forest placed 203.0.113.x among the most unusual attackers (anomaly score 1.00). It differs most from the typical attacker in: mean seconds between commands = 12 (far above the typical 0); shell commands = 6 (far above the typical 0); distinct shell commands = 6 (far above the typical 0). Rule findings for this IP: File and directory discovery, Network configuration discovery, Process discovery, System information discovery.

### [MEDIUM] Behavioural anomaly (Isolation Forest)

*T1082 System Information Discovery · Discovery · confidence 95% · ml · first seen 2026-10-01 17:00 UTC · `203.0.113.x`*

The Isolation Forest placed 203.0.113.x among the most unusual attackers (anomaly score 0.90). It differs most from the typical attacker in: shell commands = 6 (far above the typical 0); distinct shell commands = 6 (far above the typical 0); command diversity (distinct/total) = 1 (far above the typical 0). Rule findings for this IP: File and directory discovery, Network configuration discovery, Process discovery, System information discovery.

### [MEDIUM] SSH tunnel / proxy abuse attempt

*T1090 Proxy · Command and Control · confidence 95% · rule · first seen 2026-10-01 18:00 UTC · `203.0.113.x`*

203.0.113.x asked the SSH server to forward 1 connection(s) to mail.example.com:25.0. The honeypot refused; the attempt shows the actor wanted to relay traffic through this host.

### [MEDIUM] Distributed SSH password spraying (3 IPs)

*T1110.003 Brute Force: Password Spraying · Credential Access · confidence 75% · rule · first seen 2026-10-01 12:00 UTC · `198.51.100.x, 198.51.100.x, 198.51.100.x`*

3 IPs used the same password 'Shared!1' as their main password against 15 different usernames, and the username lists barely overlap (partition score 1.00). The accounts were divided between hosts - a coordinated, distributed password spray designed to evade per-IP thresholds.

### [MEDIUM] SSH password spraying

*T1110.003 Brute Force: Password Spraying · Credential Access · confidence 69% · rule · first seen 2026-10-01 10:00 UTC · `192.0.2.x`*

192.0.2.x tried only 1 password(s) ('Season123' (12)) against 12 different SSH usernames (12 attempts). Reusing a handful of passwords across many accounts is password spraying, which avoids per-account lockouts.

### [MEDIUM] SSH password spraying

*T1110.003 Brute Force: Password Spraying · Credential Access · confidence 69% · rule · first seen 2026-10-01 10:09 UTC · `192.0.2.x`*

192.0.2.x tried only 1 password(s) ('Season123' (12)) against 12 different SSH usernames (12 attempts). Reusing a handful of passwords across many accounts is password spraying, which avoids per-account lockouts.

### [MEDIUM] SSH password spraying

*T1110.003 Brute Force: Password Spraying · Credential Access · confidence 69% · rule · first seen 2026-10-01 10:18 UTC · `192.0.2.x`*

192.0.2.x tried only 1 password(s) ('Season123' (12)) against 12 different SSH usernames (12 attempts). Reusing a handful of passwords across many accounts is password spraying, which avoids per-account lockouts.

### [MEDIUM] SSH password guessing (brute force)

*T1110.001 Brute Force: Password Guessing · Credential Access · confidence 61% · rule · first seen 2026-10-01 08:49 UTC · `192.0.2.x`*

192.0.2.x made 22 SSH login attempts in 1 minute(s) (22.0/min), trying 22 different passwords against 1 username(s) - about 22.0 passwords per account. Most-tried usernames: 'root' (22). Cycling many passwords per account is the signature of password guessing.

### [MEDIUM] SSH password guessing (brute force)

*T1110.001 Brute Force: Password Guessing · Credential Access · confidence 60% · rule · first seen 2026-10-01 08:42 UTC · `192.0.2.x`*

192.0.2.x made 21 SSH login attempts in 1 minute(s) (21.0/min), trying 21 different passwords against 1 username(s) - about 21.0 passwords per account. Most-tried usernames: 'root' (21). Cycling many passwords per account is the signature of password guessing.

### [MEDIUM] SSH password guessing (brute force)

*T1110.001 Brute Force: Password Guessing · Credential Access · confidence 60% · rule · first seen 2026-10-01 08:35 UTC · `192.0.2.x`*

192.0.2.x made 20 SSH login attempts in 1 minute(s) (20.0/min), trying 20 different passwords against 1 username(s) - about 20.0 passwords per account. Most-tried usernames: 'root' (20). Cycling many passwords per account is the signature of password guessing.

### [MEDIUM] Sensitive file / secret probing

*T1595.003 Active Scanning: Wordlist Scanning · Reconnaissance · confidence 60% · rule · first seen 2026-10-01 16:00 UTC · `203.0.113.x`*

203.0.113.x requested 1 file(s) that typically contain secrets or configuration: /.env. The decoy served a fake credential (honeytoken) in response, so any later use of it will be detected.

### [MEDIUM] SSH password guessing (brute force)

*T1110.001 Brute Force: Password Guessing · Credential Access · confidence 60% · rule · first seen 2026-10-01 08:28 UTC · `192.0.2.x`*

192.0.2.x made 19 SSH login attempts in 1 minute(s) (19.0/min), trying 19 different passwords against 1 username(s) - about 19.0 passwords per account. Most-tried usernames: 'root' (19). Cycling many passwords per account is the signature of password guessing.

### [MEDIUM] SSH password guessing (brute force)

*T1110.001 Brute Force: Password Guessing · Credential Access · confidence 59% · rule · first seen 2026-10-01 08:21 UTC · `192.0.2.x`*

192.0.2.x made 18 SSH login attempts in 1 minute(s) (18.0/min), trying 18 different passwords against 1 username(s) - about 18.0 passwords per account. Most-tried usernames: 'root' (18). Cycling many passwords per account is the signature of password guessing.

### [MEDIUM] SSH password guessing (brute force)

*T1110.001 Brute Force: Password Guessing · Credential Access · confidence 58% · rule · first seen 2026-10-01 08:14 UTC · `192.0.2.x`*

192.0.2.x made 17 SSH login attempts in 1 minute(s) (17.0/min), trying 17 different passwords against 1 username(s) - about 17.0 passwords per account. Most-tried usernames: 'root' (17). Cycling many passwords per account is the signature of password guessing.

### [MEDIUM] SSH password guessing (brute force)

*T1110.001 Brute Force: Password Guessing · Credential Access · confidence 58% · rule · first seen 2026-10-01 08:07 UTC · `192.0.2.x`*

192.0.2.x made 16 SSH login attempts in 1 minute(s) (16.0/min), trying 16 different passwords against 1 username(s) - about 16.0 passwords per account. Most-tried usernames: 'root' (16). Cycling many passwords per account is the signature of password guessing.

### [MEDIUM] SSH password guessing (brute force)

*T1110.001 Brute Force: Password Guessing · Credential Access · confidence 57% · rule · first seen 2026-10-01 08:00 UTC · `192.0.2.x`*

192.0.2.x made 15 SSH login attempts in 1 minute(s) (15.0/min), trying 15 different passwords against 1 username(s) - about 15.0 passwords per account. Most-tried usernames: 'root' (15). Cycling many passwords per account is the signature of password guessing.

### [MEDIUM] SSH credential stuffing

*T1110.004 Brute Force: Credential Stuffing · Credential Access · confidence 53% · rule · first seen 2026-10-01 11:00 UTC · `192.0.2.x`*

192.0.2.x tried 12 distinct username:password pairs over 12 usernames and 12 passwords, averaging 1.0 password(s) per username. Each account is tried with its 'own' password, which is how leaked combo lists are replayed (credential stuffing) rather than guessed.

### [MEDIUM] SSH credential stuffing

*T1110.004 Brute Force: Credential Stuffing · Credential Access · confidence 53% · rule · first seen 2026-10-01 11:11 UTC · `192.0.2.x`*

192.0.2.x tried 12 distinct username:password pairs over 12 usernames and 12 passwords, averaging 1.0 password(s) per username. Each account is tried with its 'own' password, which is how leaked combo lists are replayed (credential stuffing) rather than guessed.

### [MEDIUM] SSH credential stuffing

*T1110.004 Brute Force: Credential Stuffing · Credential Access · confidence 53% · rule · first seen 2026-10-01 11:22 UTC · `192.0.2.x`*

192.0.2.x tried 12 distinct username:password pairs over 12 usernames and 12 passwords, averaging 1.0 password(s) per username. Each account is tried with its 'own' password, which is how leaked combo lists are replayed (credential stuffing) rather than guessed.

### [LOW] System information discovery

*T1082 System Information Discovery · Discovery · confidence 78% · rule · first seen 2026-10-01 17:00 UTC · `203.0.113.x`*

After logging in, 203.0.113.x ran 2 system information discovery command(s): `uname -a`; `cat /proc/cpuinfo`. Attackers profile a new host (CPU, users, network) to decide what to deploy on it.

### [LOW] System information discovery

*T1082 System Information Discovery · Discovery · confidence 78% · rule · first seen 2026-10-01 17:20 UTC · `203.0.113.x`*

After logging in, 203.0.113.x ran 2 system information discovery command(s): `uname -a`; `cat /proc/cpuinfo`. Attackers profile a new host (CPU, users, network) to decide what to deploy on it.

### [LOW] Web content / wordlist scanning

*T1595.003 Active Scanning: Wordlist Scanning · Reconnaissance · confidence 76% · rule · first seen 2026-10-01 14:00 UTC · `198.51.100.x`*

198.51.100.x requested 20 distinct paths (20 requests) and 100% of them returned errors. Examples: /page0, /page1, /page2, /page3, /page4, /page5, /page6, /page7. Requesting many guessed paths that mostly do not exist is wordlist-driven content discovery.

### [LOW] Web content / wordlist scanning

*T1595.003 Active Scanning: Wordlist Scanning · Reconnaissance · confidence 76% · rule · first seen 2026-10-01 14:01 UTC · `198.51.100.x`*

198.51.100.x requested 20 distinct paths (20 requests) and 100% of them returned errors. Examples: /page0, /page1, /page2, /page3, /page4, /page5, /page6, /page7. Requesting many guessed paths that mostly do not exist is wordlist-driven content discovery.

### [LOW] System owner / user discovery

*T1033 System Owner/User Discovery · Discovery · confidence 70% · rule · first seen 2026-10-01 17:00 UTC · `203.0.113.x`*

After logging in, 203.0.113.x ran 1 system owner / user discovery command(s): `whoami`. Attackers profile a new host (CPU, users, network) to decide what to deploy on it.

### [LOW] Process discovery

*T1057 Process Discovery · Discovery · confidence 70% · rule · first seen 2026-10-01 17:00 UTC · `203.0.113.x`*

After logging in, 203.0.113.x ran 1 process discovery command(s): `ps aux`. Attackers profile a new host (CPU, users, network) to decide what to deploy on it.

### [LOW] Network configuration discovery

*T1016 System Network Configuration Discovery · Discovery · confidence 70% · rule · first seen 2026-10-01 17:00 UTC · `203.0.113.x`*

After logging in, 203.0.113.x ran 1 network configuration discovery command(s): `ifconfig`. Attackers profile a new host (CPU, users, network) to decide what to deploy on it.

### [LOW] File and directory discovery

*T1083 File and Directory Discovery · Discovery · confidence 70% · rule · first seen 2026-10-01 17:00 UTC · `203.0.113.x`*

After logging in, 203.0.113.x ran 1 file and directory discovery command(s): `ls -la`. Attackers profile a new host (CPU, users, network) to decide what to deploy on it.

### [LOW] System owner / user discovery

*T1033 System Owner/User Discovery · Discovery · confidence 70% · rule · first seen 2026-10-01 17:20 UTC · `203.0.113.x`*

After logging in, 203.0.113.x ran 1 system owner / user discovery command(s): `whoami`. Attackers profile a new host (CPU, users, network) to decide what to deploy on it.

### [LOW] Process discovery

*T1057 Process Discovery · Discovery · confidence 70% · rule · first seen 2026-10-01 17:20 UTC · `203.0.113.x`*

After logging in, 203.0.113.x ran 1 process discovery command(s): `ps aux`. Attackers profile a new host (CPU, users, network) to decide what to deploy on it.

### [LOW] Network configuration discovery

*T1016 System Network Configuration Discovery · Discovery · confidence 70% · rule · first seen 2026-10-01 17:21 UTC · `203.0.113.x`*

After logging in, 203.0.113.x ran 1 network configuration discovery command(s): `ifconfig`. Attackers profile a new host (CPU, users, network) to decide what to deploy on it.

### [LOW] File and directory discovery

*T1083 File and Directory Discovery · Discovery · confidence 70% · rule · first seen 2026-10-01 17:21 UTC · `203.0.113.x`*

After logging in, 203.0.113.x ran 1 file and directory discovery command(s): `ls -la`. Attackers profile a new host (CPU, users, network) to decide what to deploy on it.

### [LOW] Known bot library: Go x/crypto/ssh client

*T1110 Brute Force · Credential Access · confidence 60% · rule · first seen 2026-10-01 08:00 UTC · `192.0.2.x`*

192.0.2.x presented the client version 'SSH-2.0-Go', a known fingerprint of Go x/crypto/ssh client (bot library), in 3 event(s).

### [LOW] Known bot library: Go x/crypto/ssh client

*T1110 Brute Force · Credential Access · confidence 60% · rule · first seen 2026-10-01 08:07 UTC · `192.0.2.x`*

192.0.2.x presented the client version 'SSH-2.0-Go', a known fingerprint of Go x/crypto/ssh client (bot library), in 4 event(s).

### [LOW] Known bot library: Go x/crypto/ssh client

*T1110 Brute Force · Credential Access · confidence 60% · rule · first seen 2026-10-01 08:14 UTC · `192.0.2.x`*

192.0.2.x presented the client version 'SSH-2.0-Go', a known fingerprint of Go x/crypto/ssh client (bot library), in 4 event(s).

### [LOW] Known bot library: Go x/crypto/ssh client

*T1110 Brute Force · Credential Access · confidence 60% · rule · first seen 2026-10-01 08:21 UTC · `192.0.2.x`*

192.0.2.x presented the client version 'SSH-2.0-Go', a known fingerprint of Go x/crypto/ssh client (bot library), in 4 event(s).

### [LOW] Known bot library: Go x/crypto/ssh client

*T1110 Brute Force · Credential Access · confidence 60% · rule · first seen 2026-10-01 08:28 UTC · `192.0.2.x`*

192.0.2.x presented the client version 'SSH-2.0-Go', a known fingerprint of Go x/crypto/ssh client (bot library), in 4 event(s).

### [LOW] Known bot library: Go x/crypto/ssh client

*T1110 Brute Force · Credential Access · confidence 60% · rule · first seen 2026-10-01 08:35 UTC · `192.0.2.x`*

192.0.2.x presented the client version 'SSH-2.0-Go', a known fingerprint of Go x/crypto/ssh client (bot library), in 4 event(s).

### [LOW] Known bot library: Go x/crypto/ssh client

*T1110 Brute Force · Credential Access · confidence 60% · rule · first seen 2026-10-01 08:42 UTC · `192.0.2.x`*

192.0.2.x presented the client version 'SSH-2.0-Go', a known fingerprint of Go x/crypto/ssh client (bot library), in 5 event(s).

### [LOW] Known bot library: Go x/crypto/ssh client

*T1110 Brute Force · Credential Access · confidence 60% · rule · first seen 2026-10-01 08:49 UTC · `192.0.2.x`*

192.0.2.x presented the client version 'SSH-2.0-Go', a known fingerprint of Go x/crypto/ssh client (bot library), in 5 event(s).

_Showing 40 of 46 findings._

## Campaigns (behavioural clusters)

| # | Campaign | IPs | Description |
|---|---|---:|---|
| 1 | SSH/Telnet brute-forcers | 8 | 8 IPs behaving as ssh/telnet brute-forcers: about 18.5 login attempts, 0 shell commands and 0 HTTP requests per IP (medians). Distinctive traits: passwords / usernames ratio high (median 18.5), passwords per username high (median 18.5), distinct passwords high (median 18.5). Shared findings: SSH password guessing (brute force) (100%), Known bot library: Go x/crypto/ssh client (100%), Shared SSH tooling across 8 IPs (100%). |
| 2 | Low-volume login probes | 8 | 8 IPs behaving as low-volume login probes: about 1 login attempts, 0 shell commands and 0 HTTP requests per IP (medians). Distinctive traits: TCP connections low (median 1), mean session duration (s) low (median 2), longest session (s) low (median 2). Shared findings: Honeytoken credential harvested and replayed (25%), Sensitive file / secret probing (12%). |
| 0 | Port / banner scanners | 4 | 4 IPs behaving as port / banner scanners: about 0 login attempts, 0 shell commands and 0 HTTP requests per IP (medians). Distinctive traits: connections without any login/request high (median 3), distinct ports touched high (median 3), distinct services touched high (median 3). Shared findings: Port / service scanning (100%). |
| 3 | Low-volume login probes | 3 | 3 IPs behaving as low-volume login probes: about 5 login attempts, 0 shell commands and 0 HTTP requests per IP (medians). Distinctive traits: distinct usernames high (median 5), TCP connections low (median 1). Shared findings: Distributed SSH password spraying (3 IPs) (100%). |
| 4 | Credential stuffers | 3 | 3 IPs behaving as credential stuffers: about 12 login attempts, 0 shell commands and 0 HTTP requests per IP (medians). Distinctive traits: distinct usernames high (median 12), distinct passwords high (median 12), login attempts high (median 12). Shared findings: SSH credential stuffing (100%). |
| 5 | Password sprayers | 3 | 3 IPs behaving as password sprayers: about 12 login attempts, 0 shell commands and 0 HTTP requests per IP (medians). Distinctive traits: distinct usernames high (median 12), login attempts high (median 12), login attempts per minute high (median 12). Shared findings: SSH password spraying (100%). |

2 attacker(s) were flagged as behavioural anomalies by the Isolation Forest.

## Indicators

- **credential**: 66
- **ipv4**: 35
- **hassh**: 1
- **url**: 1

| Payload URL (never fetched) | Seen | Sources |
|---|---:|---:|
| `https://about.censys.io/` | 1 | 1 |

## Recommendations for defenders

1. **Eliminate password-based remote login** - Disable SSH password authentication (keys or certificates only), never ship default credentials, enforce MFA on web logins and rate-limit authentication (fail2ban / reverse-proxy limits). Every credential observed in this report is being tried against the whole internet right now. _(T1110, T1110.001, T1110.003, T1110.004)_
2. **Shrink the exposed surface** - Expose only services that must be public, keep admin interfaces behind a VPN or allow-list, and assume any listening port is found within minutes. Scanning volume is background noise - use it to verify exposure, not as an alert in itself. _(T1595.001, T1595.003)_
3. **Never serve configuration or VCS files** - Block dotfiles (/.env, /.git/) and backups at the web server, keep secrets out of the web root and rotate any credential that has ever been exposed. The honeytoken replay shows harvested secrets are tried against other services within hours. _(T1552.001)_
4. **Disable SSH forwarding where unused** - Set AllowTcpForwarding no (and PermitTunnel no) in sshd_config unless a host is meant to be a jump box; compromised hosts are routinely used as proxies for spam and credential stuffing. _(T1090)_
5. **Share and consume indicators** - Feed the attacker IPs, HASSH fingerprints and payload hashes from the STIX export into blocklists and share them with peers (ISAC, abuse contacts). Many sources are compromised devices, so prefer time-limited blocks over permanent ones. _(T1584.005)_
6. **Alert on discovery bursts after login** - Discovery commands are harmless alone but a burst of uname / cat /proc/cpuinfo / whoami right after a new login is a strong compromise signal on production hosts. _(T1016, T1033, T1057, T1082, T1083)_

## Methodology and limitations

Data comes from low-interaction honeypot sensors that only emulate SSH, Telnet and a web application. No real commands are executed and no payloads are downloaded, so post-login behaviour is limited to what attackers attempt before noticing the emulation. Many attacking IPs are compromised or rented machines; attribution is not possible from this data. Detection thresholds were tuned on synthetic data, so real-world precision and recall will differ. GeoIP data is approximate.
