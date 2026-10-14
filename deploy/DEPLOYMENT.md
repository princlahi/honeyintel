# Deploying honeyintel on a small cloud VPS

> [!WARNING]
> **Never run this on a home network, a work network, or any machine with anything valuable on it.**
> A honeypot invites hostile traffic by design. Use a dedicated, disposable VPS in its own
> cloud account/project, with no credentials, keys, VPN access or data belonging to anything else.
> Only deploy on infrastructure you own or are explicitly permitted to use, and **read your
> provider's terms of service / acceptable-use policy first** - some providers forbid honeypots
> or require you to tell them. See [`SECURITY.md`](../SECURITY.md) for the legal and ethics notes.

This guide takes a fresh Ubuntu 24.04 (or 22.04) VPS to a running honeypot in about 30 minutes.
Commands marked **(laptop)** run on your own computer; everything else runs on the server.

## 0. What you need

| Item | Recommendation |
|---|---|
| VPS | 1 vCPU, 1-2 GB RAM, 25 GB disk, public IPv4. Any provider whose AUP allows honeypots. |
| OS | Ubuntu 24.04 LTS (22.04 also works) |
| Account | A **separate** cloud account or project, billing alerts on, no other resources in it |
| Your laptop | An SSH key pair (`ssh-keygen -t ed25519`) |
| Optional | GeoIP databases: MaxMind GeoLite2 (free account) or DB-IP Lite (no account) |

The finished layout:

```
internet ──► :22  ──► sensors (fake SSH)      ─┐
         ──► :80  ──► sensors (fake HTTP)      ├─► JSONL logs ─► engine (no network) ─► SQLite ─► dashboard (127.0.0.1:8501)
         ──► :23  ──► sensors (fake Telnet)   ─┘                                                    ▲
you      ──► :49222 (real sshd, key-only) ───────────────────── SSH tunnel ──────────────────────────┘
```

### Two ways to run it

| | **A. Full stack on the server** (steps 1-12) | **B. Free tier: sensors on the server, analysis on your PC** ([section 13](#13-free-tier-option-sensors-on-the-server-analysis-on-your-pc)) |
|---|---|---|
| Server size | 1 vCPU, 1.5-2 GB RAM | anything with 1 GB RAM (Oracle Always Free, Google `e2-micro`) |
| Cost | roughly $4-6 / month | $0 on an always-free tier |
| Where you look at the data | dashboard via SSH tunnel | dashboard on your own PC after `pull-logs` |
| What lives on the server | logs + database + reports | only the raw logs |

Option B follows steps 1-4 and 6-7 below, then section 13 instead of steps 5 and 8.

## 1. First login and an admin user

**(laptop)** Log in with the credentials/key your provider gave you:

```bash
ssh root@SERVER_IP
```

Create a non-root admin user and give it your key:

```bash
adduser alice
usermod -aG sudo alice
mkdir -p /home/alice/.ssh && cp ~/.ssh/authorized_keys /home/alice/.ssh/
chown -R alice:alice /home/alice/.ssh && chmod 700 /home/alice/.ssh && chmod 600 /home/alice/.ssh/authorized_keys
apt-get update && apt-get -y upgrade && apt-get install -y git sqlite3
```

## 2. Get the code

```bash
git clone https://github.com/princlahi/honeyintel.git /opt/honeyintel
chmod +x /opt/honeyintel/deploy/scripts/*.sh
```

If the repository is private, copy it from your own checkout instead, so the server never needs
GitHub credentials. **(laptop)**, from the repository folder:

```bash
git archive --format=tar HEAD | ssh ubuntu@SERVER_IP 'sudo mkdir -p /opt/honeyintel && sudo tar -x -C /opt/honeyintel && sudo chmod 755 /opt/honeyintel/deploy/scripts/*.sh'
```

Use the same command to update the server later, then rebuild (`docker compose ... up -d --build`).

## 3. Move the real SSH to a high port, key-only, and set up the firewall

The honeypot needs port 22, so the real `sshd` moves to a high port (49222 here), accepts only
keys, refuses root, and only lets your admin user in. `harden-host.sh` does this and also
configures `ufw` (deny inbound by default; allow the admin port rate-limited plus 22/80/23 for the
honeypot) and turns on unattended security upgrades. It refuses to run if your admin user has no
authorized key, so you cannot lock yourself out by accident.

```bash
cd /opt/honeyintel
ADMIN_USER=alice ADMIN_SSH_PORT=49222 ./deploy/scripts/harden-host.sh
```

**Keep that session open.** **(laptop)** In a *second* terminal, prove the new port works:

```bash
ssh -p 49222 alice@SERVER_IP
```

Only after this works, close the first session. Recommended `~/.ssh/config` entry **(laptop)**:

```
Host honeypot
    HostName SERVER_IP
    Port 49222
    User alice
    IdentityFile ~/.ssh/id_ed25519
    LocalForward 8501 127.0.0.1:8501
```

The resulting firewall is equivalent to:

```bash
ufw default deny incoming
ufw default allow outgoing
ufw limit 49222/tcp      # real sshd (admin)
ufw allow 22/tcp         # honeypot SSH
ufw allow 80/tcp         # honeypot HTTP
ufw allow 23/tcp         # honeypot Telnet
ufw enable
```

> Ports published by Docker bypass `ufw` (Docker programs iptables itself). That is why the
> compose file publishes only the three honeypot ports plus the dashboard on `127.0.0.1`, and why
> container egress is blocked separately in step 6.

## 4. Install Docker Engine

Use Docker's official repository (not the distribution's `docker.io` package):

```bash
install -m 0755 -d /etc/apt/keyrings
curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
chmod a+r /etc/apt/keyrings/docker.asc
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo "$VERSION_CODENAME") stable" > /etc/apt/sources.list.d/docker.list
apt-get update && apt-get install -y docker-ce docker-ce-cli containerd.io docker-compose-plugin
```

## 5. Configure and start honeyintel

Edit `config/docker.yaml`:

* `sensors.sensor_id` - a name for this host (useful when you run several);
* `sensors.http.honeytoken_password` - optional; leave unset for a random per-deployment value;
* persona settings under `sensors.shell` if you want a different fake hostname/OS.

Optional GeoIP, into `/opt/honeyintel/geoip/` - either of:

* **MaxMind GeoLite2** (free account, or `geoipupdate`): `GeoLite2-City.mmdb` and `GeoLite2-ASN.mmdb`;
* **DB-IP Lite** (no account, CC BY 4.0): the monthly `dbip-city-lite-YYYY-MM.mmdb.gz` and
  `dbip-asn-lite-YYYY-MM.mmdb.gz` from <https://db-ip.com/db/lite.php>, unpacked with `gunzip`.
  The newest month is used automatically.

Without them everything still works; maps and ASN tables stay empty. Reports and the dashboard
show the credit line each licence requires.

```bash
cd /opt/honeyintel
mkdir -p geoip
docker compose up -d --build
docker compose ps            # sensors should become "healthy" within a minute
docker compose logs -f sensors
```

## 6. Block outbound traffic from the containers

The sensors must never be able to initiate connections. The engine container already has
`network_mode: none`; the two bridge networks get DROP rules in Docker's `DOCKER-USER` chain
(replies to inbound connections are still allowed). Install the unit so the rules survive reboots
and Docker restarts:

```bash
cp deploy/systemd/honeyintel-egress.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now honeyintel-egress.service
./deploy/scripts/docker-egress-block.sh status
```

Verify from inside the honeypot network (should **fail** with a timeout):

```bash
docker run --rm --network honeyintel_honeynet busybox:1.36 wget -T 5 -q -O- http://example.com/ && echo "EGRESS OPEN - investigate" || echo "egress blocked"
```

Blocked attempts are logged by the kernel with the prefix `honeyintel-egress:`
(`journalctl -k | grep honeyintel-egress`). A hit there means something inside a container tried
to reach out - treat it as a possible compromise of the honeypot and rebuild the server.

## 7. Check that it works

**(laptop)**

```bash
ssh -o StrictHostKeyChecking=no -p 22 root@SERVER_IP     # the fake SSH; any password; Ctrl+C
curl -s http://SERVER_IP/ | head -5                        # the decoy landing page
```

Your own test traffic shows up like any attacker's. Real attacks typically start within minutes of
the IP going live.

## 8. Dashboard through an SSH tunnel

The dashboard listens on `127.0.0.1:8501` on the server only. **(laptop)**

```bash
ssh -p 49222 -L 8501:127.0.0.1:8501 alice@SERVER_IP     # or simply: ssh honeypot
```

Then open <http://localhost:8501>. Analysis refreshes every 10 minutes (the engine's pipeline
interval); use **Refresh data** in the sidebar after a cycle.

## 9. Log rotation and backups

Rotation happens in three layers:

1. the sensors rotate `events.jsonl` by size (`rotate_max_bytes`, default 100 MB) and keep
   `rotate_keep` files - disk use is bounded even if nothing else runs;
2. a daily timer gzips rotated files and deletes archives older than 90 days;
3. Docker's own container logs are capped at 3 x 10 MB per container.

Captured payload blobs are deleted after `PAYLOAD_RETENTION_DAYS` (default: the log retention).

Backups: the same daily job writes `/var/backups/honeyintel/honeyintel-<timestamp>.tar.gz`
(compressed logs + an online, WAL-safe SQLite backup) and keeps 14 days. Set `BACKUP_REMOTE` in
the unit to also copy each backup off-host with `rsync`.

```bash
cp deploy/systemd/honeyintel-maintenance.service deploy/systemd/honeyintel-maintenance.timer /etc/systemd/system/
cp deploy/logrotate/honeyintel /etc/logrotate.d/honeyintel
systemctl daemon-reload
systemctl enable --now honeyintel-maintenance.timer
systemctl start honeyintel-maintenance.service && tail /var/log/honeyintel-maintenance.log
```

Backups contain IP addresses (personal data) and attacker-supplied credentials: keep the backup
directory root-only and encrypt anything you copy off the server.

## 10. Reports and indicators

```bash
cd /opt/honeyintel
docker compose exec engine honeyintel report --days 7 --anonymize      # safe-to-share version
docker compose exec engine honeyintel report --days 7                  # internal version
docker compose exec engine honeyintel iocs --format stix --anonymize --out /data/reports/iocs.stix.json
docker compose cp engine:/data/reports ./reports-export
```

**(laptop)** `scp -P 49222 -r alice@SERVER_IP:/opt/honeyintel/reports-export .`

The engine also writes a 7-day report automatically after each analysis cycle that ingested new
events.

## 11. Operating it

| Task | Command |
|---|---|
| Status / health | `docker compose ps` |
| Live sensor log | `docker compose logs -f sensors` |
| Force an analysis cycle | `docker compose exec engine honeyintel pipeline --once` |
| Disk usage | `docker system df -v` |
| Update | `git pull && docker compose up -d --build` |
| Stop everything | `docker compose down` (data volumes are kept) |
| Destroy all data | `docker compose down -v` |

Rebuild the VPS from scratch periodically (and immediately after any `honeyintel-egress` log
hit or unexplained process). It is disposable by design.

## 12. Troubleshooting

* **Locked out of SSH** - use your provider's web console, delete
  `/etc/ssh/sshd_config.d/00-honeyintel-admin.conf`, `systemctl restart ssh`.
* **`bind: address already in use` for port 22** - the real sshd still listens on 22
  (socket activation on Ubuntu 22.10+). Re-run `harden-host.sh` or
  `systemctl disable --now ssh.socket && systemctl restart ssh`.
* **Sensors unhealthy** - `docker compose logs sensors`; most often a permissions problem on a
  volume created by an older image (`docker compose down -v` then `up -d` recreates them).
* **Empty map** - add GeoLite2 or DB-IP Lite `.mmdb` files to `./geoip` and wait for the next cycle; IPs
  that were cached without GeoIP data are re-enriched automatically once a database is present.
* **Dashboard "No database"** - the engine has not completed its first cycle yet
  (`docker compose logs engine`).

## 13. Free-tier option: sensors on the server, analysis on your PC

On a free 1 GB server, run only the sensors and do the analysis on your own computer. This is
also the safest layout: the internet-facing machine holds nothing but raw logs.

**Pick an always-free server.** Two options that currently stay at $0 (free tiers change - check
the provider's current terms):

* **Oracle Cloud "Always Free"** - an Ampere (ARM) or AMD micro VM. CI builds and tests the sensor
  image for ARM64. Popular regions are sometimes "out of capacity"; retry or pick another region.
* **Google Cloud free tier** - one `e2-micro` VM in an eligible US region. Choose a *Standard*
  persistent disk (the default "Balanced" disk is not free) and no backup schedule.
* **AWS Free plan** - a `t3.micro` (*Free tier eligible*) paid from the sign-up credit. The Free
  plan closes the account instead of charging when the credit or its six months run out. Set the
  instance's *Credit specification* to **Standard** so CPU bursts cannot use extra credit.
* **Azure for Students** - no card at all, but the subscription only allows a few regions (listed
  under *Policy → Assignments → Allowed resource deployment regions*).

These ask for a card to verify your identity (except Azure for Students). Only choose shapes
marked *Always Free* / *Free tier eligible*, and create a **budget alert of $1** so you would hear
about any charge before it happens. Also check the provider's acceptable-use policy for honeypots
(see the warning at the top).

On AWS, Google and Oracle Ubuntu images the default login is `ubuntu` with your key and
passwordless sudo, so you can use it as the admin user (`ADMIN_USER=ubuntu`) instead of creating
one in step 1. The setup has been tested on Ubuntu 26.04 as well as 24.04. On a 1 GB server, add a
2 GB swap file before building the sensor image:

```bash
sudo fallocate -l 2G /swapfile && sudo chmod 600 /swapfile && sudo mkswap /swapfile && sudo swapon /swapfile
echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab
```

**Open the ports in the cloud firewall as well.** Cloud providers filter traffic before it reaches
the VM: allow inbound TCP 22, 80, 23 and your admin port (49222) in the Oracle *security list* /
Google *VPC firewall rules* / AWS *security group* / Azure *network security group*. Oracle's Ubuntu images also ship with their own restrictive `iptables`
rules; if a port stays unreachable after setup, check `sudo iptables -L INPUT -n --line-numbers`.

**On the server** - follow steps 1-4 (admin user, clone, hardening, Docker), then:

```bash
cd /opt/honeyintel
docker compose -f docker-compose.sensors.yml up -d --build      # sensors only
docker compose -f docker-compose.sensors.yml ps                 # wait for "healthy"
```

Then step 6 (egress block) and the maintenance timer from step 9 - both work unchanged. Here
your PC holds the full history, so the server only needs a buffer. The defaults (90 days of logs
and payloads, 14 backups that each archive *all* logs) are sized for a server that is the only
copy and can fill a small disk within months. A busy honeypot writes roughly 150-300 MB of raw
logs and 50-100 MB of payload blobs a day. Keep 30 days and one backup:

```bash
sudo mkdir -p /etc/systemd/system/honeyintel-maintenance.service.d
printf '[Service]\nEnvironment=RETENTION_DAYS=30 PAYLOAD_RETENTION_DAYS=30 BACKUP_KEEP_DAYS=1\n' | sudo tee /etc/systemd/system/honeyintel-maintenance.service.d/override.conf
sudo systemctl daemon-reload
```

Pull at least once within the retention period. Every pull prints the server's disk usage and
warns above 85%.

Finally, let your admin user download the logs - and nothing else - without a password:

```bash
sudo ADMIN_USER=alice ./deploy/scripts/setup-log-export.sh
```

This installs a root-owned `/usr/local/sbin/honeyintel-export-logs` plus a sudoers rule allowing
exactly that command (validated with `visudo` first; the argument is strictly checked).

**On your PC** - add the SSH alias from step 3 to `~/.ssh/config` (the `LocalForward` line is not
needed), install honeyintel once (`.\scripts\demo.ps1` or `pip install -e ".[all]"`), then:

```powershell
.\scripts\pull-logs.ps1 -Dashboard        # Windows
```

```bash
./scripts/pull-logs.sh --dashboard        # macOS / Linux
```

Each run downloads only the log files that changed since the last pull, then runs `ingest`,
`detect` and a 7-day report into `data\vps\` and opens the dashboard on <http://localhost:8501>.
Re-running is always safe: ingestion is idempotent. Use `-Full` / `--full` to re-download
everything. Put the optional GeoLite2 or DB-IP Lite `.mmdb` files in `data\vps\geoip\` on your PC;
a DB-IP Lite setup is refreshed automatically when DB-IP publishes a new month (skip with
`-NoGeoUpdate` / `--no-geo-update`).

To pull automatically, schedule the script (Windows Task Scheduler, or cron on macOS/Linux) without
`-Dashboard` - it is safe to run with its output redirected to a log file.
