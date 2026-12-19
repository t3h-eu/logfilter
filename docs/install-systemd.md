# Native Installation Guide (systemd Services)

This guide covers installing LogFilter directly on a Linux server (Rocky Linux 9 / RHEL 9, Debian 12/13, or Ubuntu 24.04+) using hardened `systemd` services and timers.

## 1. System Requirements

- Linux host with `systemd` (2+ vCPU, 2–4 GB RAM, 20–200 GB disk for `/srv/logfilter`).
- **Python 3.11+** (`python3.12` recommended) with `venv` and `pip`.
- **Vector >= 0.40** (`https://vector.dev/docs/setup/installation/`).
- Optional: `rsyslog` (for local RFC 5424 test sink), `openssh-client` and `xz-utils` (for remote raw archive backfill).

### Install Base Packages

**Rocky Linux 9 / RHEL 9:**
```bash
sudo dnf install -y python3.12 python3.12-pip rsyslog xz openssh-clients ca-certificates git
# Install Vector from the official Datadog/Vector RPM repository:
bash -c "$(curl -L https://setup.vector.dev)"
sudo dnf install -y vector
```

**Debian 12/13 / Ubuntu 24.04+:**
```bash
sudo apt-get update
sudo apt-get install -y python3 python3-venv python3-pip rsyslog xz-utils openssh-client ca-certificates git
# Install Vector from the official APT repository:
bash -c "$(curl -L https://setup.vector.dev)"
sudo apt-get install -y vector
```

## 2. Create Service User & Directories

```bash
sudo groupadd --system logfilter
sudo useradd --system --gid logfilter --home-dir /opt/logfilter --shell /usr/sbin/nologin logfilter

# Allow Vector to read/remove ingested NDJSON files in /srv/logfilter/in/json
sudo usermod -aG logfilter vector

# Data directories (setgid on /srv/logfilter so group logfilter is inherited)
sudo mkdir -p /srv/logfilter/{audit,features,models,replay}   /srv/logfilter/out/{archive,poc-sink/syslog,ready/incidents,spool/incidents}   /srv/logfilter/state/jobs   /srv/logfilter/in/{done,incoming,json}
sudo chown -R logfilter:logfilter /srv/logfilter
sudo chmod 2750 /srv/logfilter /srv/logfilter/{audit,features,models,out,out/*,replay,state,state/jobs}
sudo chmod 2770 /srv/logfilter/in /srv/logfilter/in/{done,incoming,json}

# Configuration directories (root-owned, group-readable by logfilter)
sudo mkdir -p /etc/logfilter/tls /opt/logfilter
sudo chown root:logfilter /opt/logfilter /etc/logfilter /etc/logfilter/tls
sudo chmod 0750 /opt/logfilter /etc/logfilter /etc/logfilter/tls
```

## 3. Install Application & Python Virtual Environment

```bash
sudo git clone https://github.com/t3h-eu/logfilter.git /opt/logfilter/src
sudo cp -r /opt/logfilter/src/logfilter /opt/logfilter/logfilter
sudo cp /opt/logfilter/src/requirements.txt /opt/logfilter/requirements.txt
sudo cp /opt/logfilter/src/requirements.lock /opt/logfilter/requirements.lock

# Create Python venv and install API dependencies
sudo python3 -m venv /opt/logfilter/venv
sudo /opt/logfilter/venv/bin/pip install --upgrade pip
sudo /opt/logfilter/venv/bin/pip install --require-hashes -r /opt/logfilter/requirements.lock

# Install CLI & maintenance scripts
sudo install -m 0755 /opt/logfilter/src/scripts/logfilter-stats /usr/local/bin/logfilter-stats
sudo install -m 0755 /opt/logfilter/src/scripts/logfilter-handoff /usr/local/sbin/logfilter-handoff
sudo install -m 0755 /opt/logfilter/src/scripts/logfilter-json-intake /usr/local/sbin/logfilter-json-intake
sudo install -m 0755 /opt/logfilter/src/scripts/logfilter-prune /usr/local/sbin/logfilter-prune
```

## 4. Configuration & TLS Certificates

Copy the example configs and tailor them to your environment:

```bash
sudo cp /opt/logfilter/src/config/vector.yaml.example /etc/vector/vector.yaml
sudo cp /opt/logfilter/src/config/scorer.json.example /etc/logfilter/scorer.json
sudo cp /opt/logfilter/src/config/api.json.example /etc/logfilter/api.json
sudo cp /opt/logfilter/src/config/api_tokens.json.example /etc/logfilter/api_tokens.json
sudo cp /opt/logfilter/src/config/tenants.json.example /etc/logfilter/tenants.json

sudo chown logfilter:logfilter /etc/logfilter/api_tokens.json
sudo chown root:logfilter /etc/logfilter/tenants.json
sudo chmod 0600 /etc/logfilter/api_tokens.json
sudo chmod 0640 /etc/logfilter/tenants.json
```

Validate the Vector pipeline:
```bash
sudo vector validate --no-environment /etc/vector/vector.yaml
```

### Generate TLS Certificate for `logfilter-api` (Optional)
If you want native HTTPS on port `8443` (recommended even behind a reverse proxy):
```bash
sudo openssl req -x509 -newkey rsa:2048 -nodes -days 365   -keyout /etc/logfilter/tls/logfilter.key   -out /etc/logfilter/tls/logfilter.crt   -subj "/CN=logfilter.example.local"
sudo chown root:logfilter /etc/logfilter/tls/logfilter.crt
sudo chown logfilter:logfilter /etc/logfilter/tls/logfilter.key
sudo chmod 0600 /etc/logfilter/tls/logfilter.key
sudo chmod 0644 /etc/logfilter/tls/logfilter.crt
```
*(If you prefer plain HTTP behind a reverse proxy, set `"tls_cert": ""` and `"tls_key": ""` in `/etc/logfilter/api.json`.)*

### Optional Local Syslog Sink (`127.0.0.1:1514`)
If you want `rsyslog` on the same host to capture the RFC 5424 output of `scorer.py`:
```bash
sudo cp /opt/logfilter/src/config/rsyslog/10-logfilter-sink.conf.example /etc/rsyslog.d/10-logfilter-sink.conf
sudo systemctl restart rsyslog
```
Otherwise, set `"syslog_target": null` (or point it to your external SIEM `["192.0.2.20", 514]`) in `/etc/logfilter/scorer.json`.

## 5. Install & Enable systemd Units

```bash
sudo cp /opt/logfilter/src/systemd/*.service /etc/systemd/system/
sudo cp /opt/logfilter/src/systemd/*.timer /etc/systemd/system/
sudo mkdir -p /etc/systemd/system/vector.service.d
sudo cp /opt/logfilter/src/systemd/vector.service.d/logfilter.conf /etc/systemd/system/vector.service.d/

sudo systemctl daemon-reload
sudo systemctl enable --now logfilter-scorer.service
sudo systemctl enable --now vector.service
sudo systemctl enable --now logfilter-api.service
sudo systemctl enable --now   logfilter-handoff.timer   logfilter-json-intake.timer   logfilter-prune.timer   logfilter-stats-warm.timer
# Enable logfilter-index.timer only if remote archive backfill is configured:
# sudo systemctl enable --now logfilter-index.timer
```

## 6. Reverse Proxy (Nginx) for Multi-Tenant & Live SSE Heatmap

When exposing `logfilter-api` through Nginx (or Nginx Proxy Manager), **disable proxy buffering** on the SSE heatmap endpoint and pass the authenticated username + shared proxy key. Set `proxy_key_sha256` in `tenants.json` to the SHA-256 hex digest of that key (`printf '%s' "$KEY" | sha256sum`). Strip untrusted identity headers such as `X-Forwarded-User`:

```nginx
location /api/v1/heatmap/stream {
    proxy_pass https://192.0.2.10:8443;
    proxy_http_version 1.1;
    proxy_set_header Connection "";
    proxy_buffering off;
    proxy_cache off;
    proxy_read_timeout 3600s;
    proxy_set_header X-Remote-User $remote_user;
    proxy_set_header X-Forwarded-User "";
    proxy_set_header X-Logfilter-Proxy-Key "YOUR_SHARED_PROXY_KEY";
}

location / {
    proxy_pass https://192.0.2.10:8443;
    proxy_set_header Host $host;
    proxy_set_header X-Remote-User $remote_user;
    proxy_set_header X-Forwarded-User "";
    proxy_set_header X-Logfilter-Proxy-Key "YOUR_SHARED_PROXY_KEY";
}
```

## 7. Optional: Remote Raw Archive Backfill (SSH Forced Command)

On your **central rsyslog archive server** (e.g. `192.0.2.20`), install `scripts/logfilter-export` and restrict a read-only `logread` user:
```bash
sudo useradd --system --create-home --shell /bin/sh logread
sudo install -m 0755 scripts/logfilter-export /usr/local/sbin/logfilter-export
```

Generate a dedicated Ed25519 key on the LogFilter host:
```bash
sudo -u logfilter ssh-keygen -t ed25519 -N "" -f /etc/logfilter/logread_ed25519
sudo chown logfilter:logfilter /etc/logfilter/logread_ed25519
sudo chmod 0600 /etc/logfilter/logread_ed25519
sudo ssh-keyscan -H 192.0.2.20 | sudo tee /etc/logfilter/known_hosts >/dev/null
```

Add the public key to `~logread/.ssh/authorized_keys` on the archive server with a strict forced command:
```text
restrict,from="192.0.2.10",command="/usr/local/sbin/logfilter-export" ssh-ed25519 AAAA... logfilter
```

Then set `archive_ssh_host` in `/etc/logfilter/api.json`, restart `logfilter-api`, and enable `logfilter-index.timer`.

## 8. Firewall & Verification

Allow only the ports you need:
- `5514/tcp` from syslog senders / central rsyslog archive host only. Firewall this port; do not expose it publicly.
- `8443/tcp` from your reverse proxy and/or trusted admin subnets.
- Keep `9600/tcp` and `9598/tcp` bound to `127.0.0.1`.

Verify all services and health:
```bash
systemctl status logfilter-scorer vector logfilter-api --no-pager
systemctl list-timers 'logfilter-*' --no-pager
curl -k https://127.0.0.1:8443/health
logfilter-stats --since -15m
```

`logfilter-stats-warm.timer` runs every 5 minutes (`OnBootSec=2min`, `OnUnitActiveSec=5min`) as `User=logfilter` and incrementally digests the last 7 days of sink files into `$LOGFILTER_BASE/state/stats-cache/*.v5.sqlite`. That keeps dashboard `GET /api/v1/stats?since=7d` warm without doing the SQLite build inside the `logfilter-api` cgroup.
