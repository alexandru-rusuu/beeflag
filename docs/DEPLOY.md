# Deploying BeeFlag for free

This guide puts BeeFlag on a free cloud VM so it collects real attacks. It takes about
30 minutes. You need a GitHub account, an SSH key on your computer, and one of the free
VM options below.

> **Before you start:** the honeypot takes over port 22. You will move your own SSH login
> to another port first. Do the steps in order and keep your first SSH window open until
> you have logged in on the new port from a second window.

## 1. Get a free VM

Any Ubuntu 22.04 or 24.04 VM with a public IPv4 address works. 1 vCPU and 1 GB of RAM is
enough.

| Provider | What to create | Cost |
|---|---|---|
| **Oracle Cloud Always Free** | Compute instance, shape `VM.Standard.E2.1.Micro` (AMD) or `VM.Standard.A1.Flex` (Arm, 1 OCPU / 6 GB), image Canonical Ubuntu | Free forever. A card is asked for identity checks only |
| **Azure for Students** | Virtual machine, size `B1s`, image Ubuntu Server 24.04 | Paid from the $100 yearly student credit, no card |
| **Google Cloud free tier** | `e2-micro` in `us-west1`, `us-central1` or `us-east1`, Ubuntu 24.04, standard persistent disk | Free within the monthly free tier. Needs a card |

When you create it, add your SSH public key and note the public IP address.

### Open the ports in the cloud firewall

| Port | For | Source |
|---|---|---|
| 22/tcp | SSH honeypot | anywhere |
| 80/tcp | HTTP honeypot | anywhere |
| 22222/tcp | **your** SSH login (after step 2) | your IP if you can, otherwise anywhere |

- **Oracle:** Networking → Virtual cloud networks → your VCN → Security lists → add
  ingress rules. Oracle's Ubuntu images also have a host firewall; open the ports there
  too:
  ```bash
  sudo iptables -I INPUT 5 -p tcp --dport 80 -j ACCEPT
  sudo iptables -I INPUT 5 -p tcp --dport 22222 -j ACCEPT
  sudo netfilter-persistent save
  ```
- **Azure:** VM → Networking → Add inbound port rule.
- **Google Cloud:** VPC network → Firewall → Create firewall rule (target: your VM).

## 2. Move your real SSH to port 22222

Log in normally (`ssh ubuntu@<VM-IP>`; the user is `azureuser` on Azure, your Google
user on GCP), then:

```bash
sudo tee /etc/ssh/sshd_config.d/10-admin.conf >/dev/null <<'EOF'
Port 22222
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
EOF
sudo sshd -t                      # must print nothing
# Ubuntu 24.04 starts SSH through a systemd socket:
sudo systemctl daemon-reload
sudo systemctl restart ssh.socket 2>/dev/null; sudo systemctl restart ssh
```

**Keep this window open.** From a second terminal on your computer:

```bash
ssh -p 22222 ubuntu@<VM-IP>
```

Only when that works, close the first window. From now on you always use `-p 22222`.
Port 22 is free for the honeypot.

## 3. Install Docker and start BeeFlag

```bash
sudo apt-get update
sudo apt-get install -y docker.io docker-compose-v2 git
sudo usermod -aG docker $USER && newgrp docker

git clone https://github.com/alexandru-rusuu/beeflag.git
cd beeflag
cp .env.example .env
sed -i 's/^BEEFLAG_SSH_PORT=.*/BEEFLAG_SSH_PORT=22/; s/^BEEFLAG_HTTP_PORT=.*/BEEFLAG_HTTP_PORT=80/' .env
docker compose up -d --build
docker compose ps
```

Check it from your computer:

```bash
nc -v <VM-IP> 22          # should print SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10
curl http://<VM-IP>/      # the fake Apache page
```

The first bots usually show up within minutes.

## 4. Block outbound traffic from the sensor

The sensors never need to open a connection to the internet, so the host firewall should
stop them if they ever try. Docker sends container traffic through the `DOCKER-USER`
chain; this rule drops every new connection that starts inside the sensor's network
(`172.30.10.0/24`, fixed in `docker-compose.yml`). Replies to attackers are not new
connections and still go out.

```bash
sudo tee /etc/systemd/system/beeflag-egress.service >/dev/null <<'EOF'
[Unit]
Description=Block outbound connections from the BeeFlag sensor
After=docker.service
Requires=docker.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh -c 'iptables -C DOCKER-USER -s 172.30.10.0/24 -m conntrack --ctstate NEW -j DROP 2>/dev/null || iptables -I DOCKER-USER -s 172.30.10.0/24 -m conntrack --ctstate NEW -j DROP'
ExecStop=/usr/sbin/iptables -D DOCKER-USER -s 172.30.10.0/24 -m conntrack --ctstate NEW -j DROP

[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload
sudo systemctl enable --now beeflag-egress
```

Test it (this must fail with a timeout):

```bash
docker compose exec sensor python -c "import urllib.request; urllib.request.urlopen('http://example.com', timeout=5)"
```

The API container is on a different network and can still download the GeoIP database.

## 5. Open the dashboard

The dashboard listens on `127.0.0.1:8000` on the VM only. Reach it through an SSH tunnel
from your computer:

```bash
ssh -p 22222 -N -L 8000:127.0.0.1:8000 ubuntu@<VM-IP>
```

Then open <http://localhost:8000>. To add a password as well, set
`BEEFLAG_DASHBOARD_PASSWORD` in `.env` and run `docker compose up -d`.

## Everyday tasks

| Task | Command (in `~/beeflag` on the VM) |
|---|---|
| See logs | `docker compose logs -f --tail 50` |
| Update | `git pull && docker compose up -d --build` |
| Stop | `docker compose down` (the data volume stays) |
| Export the blocklist | `curl -s http://127.0.0.1:8000/api/blocklist.txt?days=7 > blocklist.txt` |
| Disk usage | `docker system df -v \| grep beeflag` |

### Back up the database

SQLite's online backup copies a consistent snapshot while BeeFlag keeps running:

```bash
mkdir -p ~/backups
docker compose exec -T api python -c "import sqlite3; sqlite3.connect('/data/beeflag.db').backup(sqlite3.connect('/data/backup.db'))"
docker compose cp api:/data/backup.db ~/backups/beeflag-$(date +%F).db
```

Copy it to your computer with `scp -P 22222 'ubuntu@<VM-IP>:backups/beeflag-*.db' .`.
For a weekly backup, run `crontab -e` and add this line (cron needs `%` escaped as `\%`):

```
0 3 * * 0 cd ~/beeflag && docker compose exec -T api python -c "import sqlite3; sqlite3.connect('/data/beeflag.db').backup(sqlite3.connect('/data/backup.db'))" && docker compose cp api:/data/backup.db ~/backups/beeflag-$(date +\%F).db
```

## Safety notes

- Run BeeFlag only on a machine you control and that does nothing else important.
- Nothing attackers send is executed or downloaded, the sensor runs as a non-root user in
  a read-only container with no Linux capabilities, and step 4 stops it from connecting
  out. Even so, treat the VM as exposed: keep it updated (`sudo apt upgrade`) and do not
  store anything secret on it.
- The malware URLs in the dashboard are live. Look them up on URLhaus or VirusTotal;
  never download them on your own computer.
- Check your cloud provider's acceptable use policy. Passive honeypots are generally
  allowed; anything that attacks back is not, and BeeFlag never does.
