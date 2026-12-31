# Configuration reference

Settings are stored in `config.toml` in the data folder:

| Platform | Data folder |
|---|---|
| Windows | `%ProgramData%\CertSync Manager` |
| Docker | `/data` |
| Linux | `/var/lib/certsync-manager`, or the path in `CERTSYNC_DATA` |

The file can be edited by hand while CertSync is stopped. Passwords and tokens may be entered as plain text; they are encrypted the next time CertSync starts.

## config.toml

```toml
[general]
interval_minutes = 60                   # scheduler interval (min 5)
auto_sync = false                       # also sync on schedule, without review
dry_run = false                         # plan only, never change IIS
warn_days = 30                          # warning threshold
critical_days = 7                       # critical threshold (<= warn_days)
store = "My"                            # LocalMachine store used for IIS certificates
remove_old_certs = false                # delete replaced certificates (disables rollback)
exportable_keys = false                 # import private keys as exportable
parallelism = 8                         # servers handled at once
timeout_seconds = 180                   # per-server PowerShell timeout
alert_unbound_certs = false             # alert on expiring certificates no binding uses
use_installed_certs = false             # let servers use newer certs already in their store
verify_after_deploy = true              # TLS check of each changed binding
auto_rollback = true                    # undo if verification fails
iis_backups = 10                        # appcmd backups to keep
post_deploy_script = ""                 # PowerShell run on the server after a change

[web]
listen = "127.0.0.1:7380"               # local API address
token = "..."                           # generated automatically

[source]
kind = "none"                           # none | folder | acme | master

[source.folder]
path = ""                               # optional drop folder or share
password = ""                           # default password for protected files

[source.master]
server = ""                             # name of a server in [[servers]]
only_bound = true                       # only certificates used by bindings on the master

[source.acme]
directory = "https://acme-v02.api.letsencrypt.org/directory"
email = ""
accept_tos = false
renew_days = 30

[[source.acme.certs]]
name = "shop"
domains = ["shop.example.com", "www.shop.example.com"]
webroots = ['\\web01\c$\inetpub\shop']

[alerts]
min_level = "warning"                   # info | warning | critical
renotify_hours = 24                     # 0 = notify once

[alerts.email]
enabled = false
smtp_host = ""
port = 587
use_ssl = true
from = ""
to = []
username = ""
password = ""

[alerts.webhook]
enabled = false
kind = "teams"                          # teams | slack | generic
url = ""

[alerts.event_log]
enabled = true

[alerts.report]
enabled = false
directory = ""                          # blank = data folder\reports

[access]                                # use CertSync in a browser
enabled = false                         # true by default on Linux
listen = "0.0.0.0:7443"
https = "auto"                          # auto (own certificate) | files | off
cert_path = ""                          # files: PEM certificate with chain
key_path = ""                           # files: PEM key without a password

[helper]                                # manage IIS here for a CertSync elsewhere
enabled = false
listen = "0.0.0.0:7444"
token = ""                              # generated when enabled, sealed

[[helpers]]                             # Windows machines that manage IIS for this one
name = "win01"
url = "https://win01.example.com:7444"
token = "..."
fingerprint = "AB:CD:..."               # SHA-256 of the helper's certificate

[[servers]]
name = "This server"
host = "localhost"
enabled = true
username = ""                           # blank = the account CertSync runs as
password = ""
use_ssl = false                         # WinRM over HTTPS (5986)
port = 0                                # 0 = WinRM default (SSH: 22)
sync_all_sites = true                   # false = only the sites below
sync_sites = []
unmonitored_sites = []                  # sites that raise no alerts

[[servers]]
name = "Web farm 1"
host = "web01.example.com"
sync_all_sites = false
sync_sites = ["Shop", "Portal"]

[[servers]]
kind = "npm"                            # iis (default) | npm | ssh
name = "Docker proxy"
host = "http://10.0.0.5:81"             # admin URL
username = "certsync@example.com"
password = "..."                        # sealed on first start

[[servers]]
kind = "ssh"
name = "linux01"
host = "linux01.example.com"
username = "deploy"
private_key = """..."""                 # key text, sealed on first start
sudo = false

[[servers.deployments]]
name = "Shop"
cert_path = "/opt/shop/certs/fullchain.pem"
key_path = "/opt/shop/certs/privkey.pem"
chain_path = ""
reload = "docker restart shop"
check = "shop.example.com:443"

[[endpoints]]
host = "lb.example.com"
port = 443
sni = "www.example.com"                 # optional SNI name
```

## Environment variables (Linux)

| Variable | Purpose |
|---|---|
| `CERTSYNC_DATA` | Data folder |
| `CERTSYNC_KEY_FILE` | File containing the encryption key, for example a Docker secret. Defaults to `master.key` in the data folder |

## Data folder contents

| Path | Contents |
|---|---|
| `config.toml` | Settings |
| `state.json` | Results of the last scan and sync |
| `alerts.json`, `history.json` | Alerts, and changes with rollback information |
| `users.json`, `audit.jsonl` | Web interface users and audit log |
| `inbox` | Uploaded certificates |
| `requests` | Certificate signing requests and their keys |
| `acme` | ACME account and issued certificates |
| `web` | Self-signed certificate of the web interface and helper |
| `ssh/known_hosts` | Accepted SSH host keys |
| `logs/certsync.log` | Log file |
| `master.key` | Encryption key (Linux only) |

## Docker

- The container runs as uid 10001. When using a bind mount, run `chown 10001:10001` on the folder first.
- Behind a reverse proxy that provides HTTPS, set `https = "off"` under `[access]` and publish the port to the proxy only.
- ACME requires the web root of each site to be mounted into the container.
- The Windows Event Log and the post-deployment script are available on Windows only.
