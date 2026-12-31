# CertSync Manager

Keeps TLS certificates up to date on IIS, Nginx Proxy Manager, and Linux or Docker hosts, and warns you before they expire.

[![CI](https://github.com/syedjoharabbas/CertSync-Manager/actions/workflows/ci.yml/badge.svg)](https://github.com/syedjoharabbas/CertSync-Manager/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/syedjoharabbas/CertSync-Manager)](https://github.com/syedjoharabbas/CertSync-Manager/releases)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

![Dashboard](docs/dashboard.png)

CertSync Manager lists every HTTPS site on your servers with the certificate it uses and when that certificate expires. When you receive a renewed certificate, it works out which sites the certificate covers, shows you the planned changes, and applies the ones you approve. Each change is backed up first and checked afterwards.

It runs as a Windows desktop app, a Windows service, or on Linux and Docker with a web interface.

## Features

- Inventory of sites, certificates and expiry dates across all servers
- Alerts by email, Microsoft Teams, Slack, webhook or the Windows Event Log
- Accepts PFX, PEM, CRT and KEY, P7B and ZIP files, and matches certificates to their private keys
- Certificates from uploaded files, a shared folder, Let's Encrypt (HTTP-01), or another IIS server
- Review of every change before it is applied, plus a dry-run mode
- Verification after each change, automatic rollback on failure, and a change history
- Site lookup: find which server and certificate a given address uses
- Web interface with user accounts, view-only users and an audit log
- Command-line interface for scripts and monitoring

## Installation

### Windows

Requires Windows 10/11 or Windows Server 2016 or later (x64) and administrator rights.

1. Download the latest zip from [Releases](https://github.com/syedjoharabbas/CertSync-Manager/releases).
2. Extract it to a folder such as `C:\Program Files\CertSync Manager`. Keep both executables together.
3. Run `CertSyncManager.exe`.

The executables are not code-signed, so SmartScreen may show a warning on first run. Verify the download against the published `.sha256` file, then choose *More info* and *Run anyway*.

By default CertSync runs while its window is open. To keep it running in the background, open *Settings* and choose *Run as a Windows service*.

### Docker

```bash
docker run -d --name certsync --hostname certsync --restart unless-stopped \
  -p 7443:7443 -v certsync-data:/data joharabbas1996/certsync-manager

docker logs certsync
```

Open `https://<host>:7443` and enter the setup code from the log to create the first user. A [docker-compose.yml](docker-compose.yml) with a hardened configuration is included.

All data is stored in the `/data` volume, including `master.key`, which encrypts saved passwords. Back up the whole volume.

IIS cannot be managed from Linux directly. See [Managing IIS from Docker](#managing-iis-from-docker).

### Linux

The Linux download is a single executable for x64 systems with no dependencies, apart from the OpenSSH client for managing hosts over SSH. To run it as a service:

```bash
tar -xzf CertSync-Manager-*-linux-x64.tar.gz && cd CertSync-Manager-*-linux-x64
sudo install -m 755 certsyncmgr /usr/local/bin/
sudo install -m 644 certsync-manager.service /etc/systemd/system/
sudo useradd --system --home-dir /var/lib/certsync-manager --shell /usr/sbin/nologin certsync
sudo systemctl enable --now certsync-manager
sudo journalctl -u certsync-manager
```

Open `https://<host>:7443` and enter the setup code from the log. Run other commands as the same user, for example `sudo -u certsync certsyncmgr scan`.

## Getting started

1. Under *Servers*, add your servers and run a scan.
2. Under *Settings*, configure alerts. Send a test alert from the *Alerts* page.
3. When a renewed certificate arrives, set the certificate source to *Certificate folder* and upload the file on the *Inbox* page.
4. Choose *Sync now*, review the planned changes, and apply them.

Nothing is changed on any server until a certificate source is selected. Scheduled syncs, which apply changes without review, are off by default.

## Adding servers

### IIS

The local machine is managed directly and other servers over WinRM. Enable it on each server with `Enable-PSRemoting -Force`, and use an account that is a local administrator there.

If the machine running CertSync is not in the same domain, add the server to its trusted hosts:

```powershell
Start-Service WinRM
Set-Item WSMan:\localhost\Client\TrustedHosts -Value 'web01.example.com' -Concatenate -Force
```

### Nginx Proxy Manager

Enter the admin URL and a login without two-factor authentication. Certificates are uploaded once and assigned to every host they cover. Hosts using Let's Encrypt certificates are left unchanged, because Nginx Proxy Manager renews those itself.

### Linux and Docker hosts

Connects over SSH with a private key. For each application, specify the certificate and key paths on the host, and a command that reloads the application, such as `docker restart web` or `nginx -t && nginx -s reload`.

Files are replaced in place after a backup is made. If the reload command fails, the previous files are restored.

## How certificates are matched

A certificate is applied to a site only if it:

- covers every name the site must serve (`*.example.com` covers `www.example.com`, but not `example.com`),
- is currently valid, and
- expires later than the certificate in use.

If several certificates qualify, the one that expires last is used. You can restrict syncing to selected sites per server, and separately choose which sites are monitored.

After each change CertSync connects to the site and checks which certificate it serves. If the check fails, the previous certificate is restored. Any change can also be rolled back from the *Activity* page while the previous certificate still exists.

## Web interface

The Docker image serves the web interface by default. On Windows, enable it under *Settings > Other machines* and restart CertSync. The setup code is shown there.

HTTPS uses a self-signed certificate unless you provide your own. Its fingerprint is written to the log at startup. Anyone who signs in with a full account can change certificates on every configured server, so do not expose the interface to the internet.

To reset a password, run `certsyncmgr user add <name>`. In Docker, prefix it with `docker exec -it certsync`.

## Managing IIS from Docker

IIS can only be managed with Windows tools, which are not available in a Linux container. CertSync in Docker therefore passes IIS work to a *helper*: a CertSync Manager instance on a Windows machine with this option enabled.

```text
Browser -> CertSync in Docker -> Helper on Windows -> IIS servers
```

One helper is enough for all IIS servers it can reach. It must be running whenever CertSync scans or syncs, so run it as a Windows service. A helper is not needed if CertSync itself runs on Windows, or if you only manage Nginx Proxy Manager and Linux hosts.

1. On the Windows machine, enable the helper under *Settings > Other machines*, restart CertSync, and allow TCP port 7444 through the firewall.
2. In the web interface, add the helper under *Settings > Windows helpers* using the address and pairing token shown on the Windows machine. Compare the certificate fingerprints before saving.
3. Add IIS servers and select the helper under *Reached through*.

The pairing token allows IIS certificates to be changed. Protect it like an administrator password.

## Command line

```text
certsyncmgr scan                  Check all servers. Exit code: 0 ok, 1 warning, 2 critical
certsyncmgr sync [--dry-run]      Apply newer certificates
certsyncmgr lookup <address>      Show which server and certificate an address uses
certsyncmgr history               List changes
certsyncmgr rollback <id>         Undo a change
certsyncmgr help                  List all commands
```

On Windows, run it from an elevated prompt.

## Security

- Saved passwords and keys are encrypted with DPAPI on Windows and AES-256-GCM on Linux.
- The data folder is restricted to administrators, or to the service user on Linux.
- The desktop app communicates with the engine over a local, token-protected connection.
- The container runs as an unprivileged user.
- An `http://` admin URL for Nginx Proxy Manager sends credentials and private keys unencrypted. Use HTTPS or a trusted network.

## Documentation

- [Configuration reference](docs/configuration.md)
- [Troubleshooting](docs/troubleshooting.md)

## Building from source

Requires a stable Rust toolchain. Linux also needs the OpenSSL development headers.

```bash
cargo build --release                      # Windows
cargo build --release --bin certsyncmgr    # Linux
cargo test
```

## Upgrading from CertSync IIS

Versions up to 0.2.0 were named CertSync IIS. Close the old version before starting the new one; settings and history are moved automatically. If the old Windows service is installed, remove it first with `sc.exe stop CertSyncIIS` and `sc.exe delete CertSyncIIS`. The command-line tool is now `certsyncmgr.exe`.

## License

[Apache License 2.0](LICENSE)
