# Security, legal and ethics

A honeypot deliberately invites hostile traffic. This document describes the risks of running
honeyintel, how the project mitigates them, what remains your responsibility, and the legal and
ethical rules for collecting and sharing the data.

## 1. Never run this on a home network or a machine with anything valuable on it

Use a dedicated, disposable VPS in a **separate** cloud account or project, with no credentials,
keys, VPN links, backups or data belonging to anything else. Assume the host may eventually be
compromised and plan to rebuild it rather than clean it.

## 2. Risks of the honeypot itself, and mitigations

| Risk | How honeyintel mitigates it | Your part |
|---|---|---|
| Attacker input executed on the host | Low-interaction only: the fake shell is scripted Python on an in-memory filesystem; the sensor package contains no process, exec or outbound network APIs (enforced by `tests/test_safety.py`) | Do not modify the sensors to run real commands |
| A bug in a parser or library leads to code execution | Unprivileged uid 10001, read-only root filesystem, all capabilities dropped, `no-new-privileges`, minimal sensor image (no analysis libraries), pids/memory/CPU limits | Keep the host and images updated (`unattended-upgrades`, periodic `docker compose build --pull`) |
| The honeypot is used to attack or scan others | SSH port forwarding refused and logged; no outbound connections in code; container egress dropped and logged in `DOCKER-USER`; engine has no network at all | Install `honeyintel-egress.service`; investigate any `honeyintel-egress:` kernel log line immediately |
| Resource exhaustion (connections, memory, disk) | Per-IP rate limits and concurrency caps, global caps, timeouts, line/body/header caps, size-rotated logs with bounded retention, payload quota | Monitor disk; tune `rotate_keep` / retention for your disk size |
| Malware stored on disk | Nothing is downloaded. Bytes attackers type in are stored gzip-compressed, hashed, read-only (0400), quota-capped and never executed | Disable `capture_payloads` if your provider objects |
| Compromise of the real admin access | Real sshd on a high port, keys only, no root, single `AllowUsers` account, `ufw limit` | Protect your private key; use a passphrase or hardware key |
| Dashboard exposure | Bound to 127.0.0.1 and published on localhost only; read-only database access; reach it via SSH tunnel | Never publish port 8501 or put the dashboard behind a public reverse proxy |
| Leaking collected data | Volumes owned by the service user; backups created 0600; anonymisation for anything you share | Encrypt off-host backups; restrict who can read reports |
| Reverse-DNS lookups tipping off attackers | Off by default; the engine container has no network | Enable only if you accept that trade-off |

## 3. Legal and ethics

**This is not legal advice.** Laws differ by country; if in doubt, ask a lawyer or your
organisation's legal team before deploying.

* **Only deploy on infrastructure you own or are explicitly permitted to use.** Never deploy on an
  employer's, client's or university network without written authorisation.
* **Check your provider's terms of service / acceptable-use policy.** Some providers prohibit
  honeypots or "intentionally vulnerable" services, or require notice. Expect abuse reports about
  your IP (for example from scanners that believe *you* attacked *them*) and be ready to explain.
* **Passive and defensive only.** Do not scan, exploit, "hack back", or connect to attacker IPs;
  do not download or run captured payloads; do not use collected credentials anywhere. honeyintel
  is built so that it cannot do these things - keep it that way.
* **Treat IP addresses as personal data.** Under GDPR and similar laws an IP address can identify
  a person (many attacking IPs are infected home devices whose owners are victims too). Have a
  purpose and a lawful basis (typically legitimate interest in security research or defence),
  keep only what you need, set a retention period (the maintenance job defaults to 90 days for raw
  logs), secure the data, and honour applicable data-subject rights.
* **Never publish raw credentials tied to real victims.** Credential lists that attackers try often
  come from real breaches and can contain real people's passwords. Publish aggregates (top
  passwords, masked) at most, never username:password pairs linked to identifiable accounts or
  domains. STIX exports exclude credentials by default for this reason.
* **Anonymise anything public.** Use `--anonymize` for reports and IOC exports, and the dashboard
  toggle for screenshots. Masked IPs keep network locality without identifying hosts; keyed
  hashes keep attackers distinguishable without revealing them (keep the salt private).
* **Share responsibly.** Indicators are most useful in trusted channels (ISAC, CERT, abuse
  contacts of the source networks, MISP communities). Remember that a source IP is usually a
  compromised or rented machine, not the attacker's identity - say so when you share.
* **Law enforcement and disclosure.** If you observe something serious (for example credentials
  for a specific organisation, or child-abuse material), stop, preserve the evidence securely and
  report it to the appropriate authority rather than investigating further yourself.

## 4. Deployment checklist

- [ ] Dedicated VPS in a separate cloud account; nothing else on it
- [ ] Provider ToS/AUP checked; honeypots permitted
- [ ] Real sshd on a high port, key-only, `AllowUsers` set; verified from a second terminal
- [ ] `ufw` enabled; only the admin port and honeypot ports open
- [ ] Containers running as uid 10001, `docker compose ps` healthy
- [ ] `honeyintel-egress.service` enabled; egress test fails as expected
- [ ] Dashboard reachable only through the SSH tunnel
- [ ] Maintenance timer enabled; retention and backup encryption decided
- [ ] Anonymisation used for every report or screenshot you publish

## 5. Reporting a vulnerability in honeyintel

If you find a way for attacker input to reach the operating system, make an outbound connection,
escape the sensor's resource limits or break out of the container, please report it privately via
the repository's *Security* tab ("Report a vulnerability") rather than in a public issue. Include
the version, configuration and a minimal reproduction. We aim to acknowledge reports within
7 days.
