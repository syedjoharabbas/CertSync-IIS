# CertSync Manager

**A lightweight certificate syncer and expiry monitor for IIS, Nginx Proxy Manager and Linux/Docker hosts, written in Rust.**

CertSync Manager keeps track of every HTTPS binding on your IIS servers, warns you before certificates expire, and (when you ask it to) moves bindings onto renewed certificates safely: it backs up the IIS configuration first, checks that the site really serves the new certificate afterwards, and rolls back on its own if it doesn't.

It can do the same for sites behind **Nginx Proxy Manager** and for certificate files on **Linux and Docker hosts**, all from one place.

It is two small Windows executables with no runtime to install: a native desktop app and a command-line tool that also runs as a Windows service.

[![CI](https://github.com/syedjoharabbas/CertSync-Manager/actions/workflows/ci.yml/badge.svg)](https://github.com/syedjoharabbas/CertSync-Manager/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/syedjoharabbas/CertSync-Manager)](https://github.com/syedjoharabbas/CertSync-Manager/releases)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

---

## Contents

- [Why](#why)
- [Features](#features)
- [How it works](#how-it-works)
- [Requirements](#requirements)
- [Install](#install)
- [First run](#first-run)
- [The desktop app](#the-desktop-app)
- [Certificate sources](#certificate-sources)
- [The Inbox: certificates you receive as files](#the-inbox-certificates-you-receive-as-files)
- [Syncing](#syncing)
- [Safety: verification, backups and rollback](#safety-verification-backups-and-rollback)
- [Scheduling and automatic sync](#scheduling-and-automatic-sync)
- [Alerts](#alerts)
- [Managing remote servers (WinRM)](#managing-remote-servers-winrm)
- [Nginx Proxy Manager](#nginx-proxy-manager)
- [Linux and Docker hosts (SSH)](#linux-and-docker-hosts-ssh)
- [Standalone or Windows service](#standalone-or-windows-service)
- [Command line](#command-line)
- [Configuration reference](#configuration-reference)
- [Data folder](#data-folder)
- [Security model](#security-model)
- [FAQ and troubleshooting](#faq-and-troubleshooting)
- [Building from source](#building-from-source)
- [Releasing](#releasing)
- [Project layout](#project-layout)
- [License](#license)

---

## Why

Renewing an IIS certificate by hand means importing a PFX on every server, then opening every site, every binding, and picking the new certificate from a list where several entries share the same name. It's easy to miss a binding on a non-standard port, and nobody notices until that site expires.

CertSync Manager does the boring parts:

- It **finds** every HTTPS binding on every server and shows which certificate each one uses and when it expires.
- It **warns** you in advance, in the app and through email, Teams, Slack, a webhook or the Windows Event Log.
- It **pairs** the files you receive (PFX, CRT + KEY, P7B, ZIP, …) with their private keys automatically.
- It **switches** every binding the new certificate covers, on every server, in one reviewed step, and proves the change worked.

## Features

**Monitoring**
- Inventory of every HTTPS binding across all servers: site, binding, host name, certificate, thumbprint and expiry date.
- Warning and critical thresholds (30 and 7 days by default).
- Checks of extra TLS endpoints that aren't IIS bindings (a load balancer, an appliance, another web server).
- Alerts when a server is unreachable, or a binding points at a certificate that's missing from the store.
- Optional alerts for expiring certificates that no binding uses.

**Certificate intake**
- Accepts `.pfx`/`.p12`, `.crt`/`.cer`/`.pem` (PEM or DER), `.p7b`/`.p7c`, `.key` (PKCS#8, PKCS#1, SEC1 and encrypted PKCS#8) and `.zip` downloads containing any of them.
- Matches each certificate with its private key by comparing public keys, so file names don't matter.
- Builds the full chain from intermediates found alongside it.
- Optional CSR generation (RSA 2048/3072/4096 or ECDSA P-256/P-384) for teams that order certificates themselves.

**Sync**
- Four certificate sources: none (monitor only), certificate folder / Inbox, ACME (Let's Encrypt or any RFC 8555 CA), and a master IIS server.
- Optional reuse of newer certificates that are already installed on a server.
- Wildcard-aware matching that never downgrades a binding to a certificate expiring sooner.
- A per-server list of the sites a sync may change.
- A review dialog that shows every planned change before anything happens, with per-binding checkboxes.
- A dry-run mode.

**Safety**
- An IIS configuration backup (`appcmd add backup`) before every change.
- Post-change verification: a TLS handshake to each changed binding *on the server itself*, with automatic rollback on failure.
- A change history with one-click rollback. A rolled-back certificate is held so it isn't redeployed.

**Alerts**
- An in-app Alerts page with acknowledge and auto-resolve.
- Email (SMTP), Microsoft Teams, Slack, generic JSON webhook, Windows Event Log, and an HTML/JSON report after each scan.
- De-duplication, escalation (warning → critical), and a configurable re-notify interval.

**Operations**
- Runs standalone inside the app, or as a Windows service that keeps working when you sign out.
- Manages the local machine and remote servers over WinRM / PowerShell remoting.
- Also updates [Nginx Proxy Manager](#nginx-proxy-manager) hosts through its API, and certificate files on [Linux and Docker hosts](#linux-and-docker-hosts-ssh) over SSH.
- Secrets sealed with machine-scope DPAPI; data folder restricted to SYSTEM and Administrators.
- A scriptable CLI with monitoring-friendly exit codes.

**Desktop app**
- Native Windows UI (egui, Direct3D 12), not a browser page.
- Light, dark and automatic themes; zoom with Ctrl + mouse wheel or Ctrl +/−.
- Every piece of text can be selected and copied; fields support copy/paste and right-click menus.
- Keyboard navigation and screen-reader support (AccessKit).

## How it works

```mermaid
flowchart LR
    subgraph PC["Machine running CertSync Manager"]
        GUI["CertSyncManager.exe<br/>desktop app"]
        ENG["certsyncmgr.exe<br/>engine (standalone child process<br/>or Windows service)"]
        DATA[("%ProgramData%\CertSync Manager<br/>config, state, history, inbox")]
        GUI -- "local API<br/>127.0.0.1:7380 + token" --> ENG
        ENG --- DATA
    end
    ENG -- "PowerShell<br/>(local)" --> L["This server<br/>IIS"]
    ENG -- "WinRM<br/>Invoke-Command" --> R1["web01<br/>IIS"]
    ENG -- "WinRM" --> R2["web02<br/>IIS"]
    ENG -- "HTTP API" --> N["Nginx Proxy Manager"]
    ENG -- "SSH" --> X["Linux / Docker hosts"]
    SRC["Certificate source<br/>Inbox / folder / ACME / master"] --> ENG
```

- **The engine** (`certsyncmgr.exe`) does all the work: scheduling, scanning, syncing, alerting and history. It talks to IIS through small embedded PowerShell scripts that use `Microsoft.Web.Administration`, run locally or on remote servers with `Invoke-Command`. Nginx Proxy Manager is reached through its own API, and Linux hosts with Windows' built-in `ssh.exe`.
- **The desktop app** (`CertSyncManager.exe`) is only a client. It talks to the engine over a local HTTP API on `127.0.0.1:7380`, protected by a token. In standalone mode the app starts the engine itself, hidden, and stops it when you close the window. In service mode it connects to the running service.

A **scan** reads every server's bindings and certificate store. It never changes anything.

A **sync** works in four steps:

1. It collects candidate certificates from the configured source.
2. For each server, it plans which bindings should move to which certificate.
3. It deploys: back up, import (only if needed), rebind, verify, and roll back if verification fails.
4. It records the result in the history and raises alerts.

## Requirements

| | |
|---|---|
| **Machine running CertSync** | Windows 10/11 or Windows Server 2016 or later, x64. The desktop app needs Direct3D 12. Administrator rights, because reading and changing IIS requires them. |
| **IIS servers** | IIS 8 or later with Windows PowerShell 5.1 (`Microsoft.Web.Administration` ships with IIS). |
| **Remote servers** | WinRM enabled (`Enable-PSRemoting`), and an account that is an administrator on them. |
| **Nginx Proxy Manager** (optional) | Version 2 with the admin page reachable from the CertSync machine, and a login without two-factor sign-in. |
| **Linux / Docker hosts** (optional) | The Windows *OpenSSH Client* feature on the CertSync machine. On the host: an SSH key without a passphrase, `sh`, and `base64`. |

Nothing else is required: no .NET runtime to install, no database, no web server.

## Install

1. Download the latest `CertSync-Manager-vX.Y.Z-windows-x64.zip` from [Releases](https://github.com/syedjoharabbas/CertSync-Manager/releases).
2. Optionally, verify it against the `.sha256` file next to it:
   ```powershell
   (Get-FileHash .\CertSync-Manager-v0.3.0-windows-x64.zip -Algorithm SHA256).Hash
   ```
3. Extract it to a folder such as `C:\Program Files\CertSync Manager\`. Keep `CertSyncManager.exe` and `certsyncmgr.exe` **in the same folder**; the app looks for the engine next to itself.
4. Start **CertSyncManager.exe** and accept the administrator (UAC) prompt.

> **"Windows protected your PC"?** The executables aren't code-signed, so Microsoft Defender SmartScreen may warn the first time you run them. Click **More info → Run anyway**. To check the files are the ones published here, compare the zip's SHA-256 with the `.sha256` file (step 2), or build them yourself from source. If Windows marked the extracted files as downloaded from the internet, you can clear that once with `Get-ChildItem "C:\Program Files\CertSync Manager" | Unblock-File`.

To uninstall: in **Settings**, choose *Stop running as a service* if you enabled it. Then delete the folder, and `%ProgramData%\CertSync Manager\` if you don't want to keep the configuration and history.

### Upgrading from CertSync IIS

Up to version 0.2.0 this app was called **CertSync IIS**. Close it, then start CertSync Manager: it renames the data folder `%ProgramData%\CertSync IIS` to `%ProgramData%\CertSync Manager`, so your servers, saved passwords, Inbox and history are kept.

- **If you used the Windows service,** remove the old one first, in an administrator prompt: `sc.exe stop CertSyncIIS`, then `sc.exe delete CertSyncIIS`. Afterwards turn the service on again in Settings.
- **Scripts and scheduled tasks:** `certsync.exe` is now `certsyncmgr.exe`. The commands are the same.
- **Event Log:** new entries use the source *CertSync Manager*.

## First run

On first start CertSync creates `%ProgramData%\CertSync Manager\config.toml` with safe defaults:

- **Certificate source: None.** CertSync only scans and alerts. Nothing is ever changed until you pick a source.
- **Automatic sync: off.** Even with a source, bindings only change when you click **Sync now…** and approve the review.
- **This server** (`localhost`) is already in the server list.
- **Alerts** go to the Windows Event Log.

A typical setup:

1. **Servers → Add server** for each remote IIS server (see [WinRM](#managing-remote-servers-winrm)), then **Scan**.
2. Look at **Dashboard** and **Certificates** to see what's expiring.
3. **Settings → Alerts**: add email or a Teams/Slack webhook, then **Alerts → More → Send test alert**.
4. When a renewed certificate arrives, set **Settings → Certificate source** to *Certificate folder*, drop the files on **Inbox**, and click **Sync now…**.

## The desktop app

| Page | What it's for |
|---|---|
| **Dashboard** | A strip of servers across the top, problems first; click one to see only its sites. Below, what needs attention comes first, then the healthy sites. Click a site for its address, expiry date and certificate. |
| **Certificates** | Every binding on every server: site, binding (`IP:port:host`), certificate, thumbprint and expiry. Click a thumbprint to copy it. Tables scroll sideways when the window is narrow. |
| **Inbox** | Drop or choose the certificate files you received. Each file shows its status (*ready*, *needs key*, *chain*, *key only*, *error*). Also where you **Generate CSR** and view pending requests. |
| **Servers** | Add, edit, test or remove servers: IIS, Nginx Proxy Manager, or Linux/Docker over SSH. Per server: the connection details, **which sites a sync may change**, and **which sites are monitored**. **Bindings** (or **Hosts** / **Locations**) expands the server's sites. Also lists extra TLS **endpoints** to monitor. |
| **Alerts** | Open alerts by severity, each with the certificate, thumbprint and the bindings that use it. **Acknowledge**, **Acknowledge all**, **More → Clear acknowledged and resolved / Send test alert**. |
| **Activity** | The history of every change: old → new certificate per binding, verification result, and the IIS backup name. **Roll back** and **Release** live here. |
| **Settings** | Appearance, how CertSync runs (standalone or service), certificate source, schedule and behaviour, alert channels, and the local API. Changes apply when you click **Save settings**. |

The top bar always has three buttons:

- **Find a site…** looks up a site address; see below. In a narrow window it shows only its globe icon.
- **Scan** refreshes the inventory. It's always safe.
- **Sync now…** opens the review dialog. CertSync works out the plan without changing anything and lists every binding it would move: server, site, binding, current certificate → new certificate, and where the new one comes from. Tick the ones you want and click **Apply N selected**.

**Find a site**

**Find a site…** in the top bar (or Ctrl+K when no other dialog is open) takes a site address such as `shop.example.com` or `https://shop.example.com:8443/path`. Press Enter or **Find**. A one-line summary comes first (for example *Hosted on WEB01: site Shop (\*:443:shop.example.com)*, *Not found on your servers*, or *Users get a different certificate from the one bound in IIS*), then:

- **Certificate users get**: a live TLS check of each port, with the address it answered from, the names, issuer, expiry with the usual health badge, and the thumbprint (click to copy).
- **Address**: the addresses the name resolves to, the reverse DNS name of each, and the HTTP `Server` header.
- **In IIS**: the bindings on your servers that serve it, from their last scan: server, site, binding, the certificate bound there and its expiry. Each binding is labelled *Host name*, *Wildcard host name* or *Catch-all binding* (a binding with no host name, such as `*:443:` on Default Web Site, on the server the address points at). Bindings on the server the address points to come first. Status is **Serving** when users get that same certificate, **Different from live** when they get another one, **Elsewhere** when the binding is on a different server from the one the address points to, and **Not checked** when the live check didn't run or failed for that port (DNS failed, the time limit ran out, or there were more than four ports to check) or the binding uses the Centralized Certificate Store. Without a port, bindings on any port count, so `appointment.example.com` also finds `*:9017:appointment.example.com`; with a port, bindings on other ports are mentioned but not listed. Servers that have no scan to search are listed with the reason, and so are servers whose last scan failed, whose older bindings are still searched.
- **Next steps**, only those that apply:
  - **Show in Certificates** opens Certificates with the search set to the site name (or to the bound certificate's thumbprint when the name alone finds nothing).
  - **Add server…** when the address points at a machine that isn't in your server list. The server form opens filled in from the reverse DNS name (reverse name `WEB01.example.com` gives host `web01.example.com` and display name `WEB01`); after you save it, CertSync starts a scan, and you click **Find** again when it finishes.
  - **Scan now** when the address points at one of your servers but its last scan has no binding for the site.
  - **Monitor this address** adds `host:port` as a TLS endpoint (the same as **Add endpoint** on the Servers page); the button's explanation shows the exact `host:port`. Without a typed port, a site bound on only one port other than 443 is monitored on that port. It reads **Already monitored** when the endpoint exists.

If the address has no reverse DNS name, or its `Server` header shows something other than IIS (`Microsoft-IIS` or `Microsoft-HTTPAPI`), CertSync says it couldn't identify the server rather than guessing. The header check only filters out obvious non-IIS front ends: a reverse proxy that passes the backend's header through can't be detected, so use **Test** in the server form before saving. The live check stops after about 35 seconds; ports it didn't reach show as not checked. Wildcards such as `*.example.com` and other invalid addresses are rejected in the dialog. The lookup only reads; nothing changes until you pick a next step. While Settings has unsaved changes, **Add server…** and **Monitor this address** stay disabled until you save or revert them.

**Keyboard and accessibility**

- Ctrl + mouse wheel, Ctrl + `+`/`−`, and Ctrl + `0` set the zoom, which is remembered per user.
- Tab moves through controls in the order you see them, and Esc closes dialogs.
- Right-click any field for Copy/Paste; any label can be selected and copied.
- The theme can be Auto (follows Windows), Light or Dark.
- UI preferences are stored per user in `%APPDATA%\CertSync Manager\ui.json`.
- Launch options `--page <dashboard|certificates|inbox|servers|alerts|activity|settings>` and `--theme <light|dark>` open the app on a given page or theme without saving it. `--find <site>` opens **Find a site** with that address and looks it up once the app is connected.

## Certificate sources

Chosen in **Settings → Certificate source**. Only one source is active at a time; Inbox uploads are read by every source except *None*.

### None (monitor only)
The default. Scans and alerts only; a sync does nothing.

### Certificate folder
Uses the files on the **Inbox** page plus, optionally, a **drop folder or share** (for example `\\fileserver\certs$`) that someone else fills. A **default password** is tried for password-protected files. See [the Inbox](#the-inbox-certificates-you-receive-as-files).

### ACME / Let's Encrypt
CertSync requests and renews certificates itself, using a minimal built-in RFC 8555 client:
- CA: Let's Encrypt, Let's Encrypt staging, or any custom ACME directory URL.
- Account email, a terms-of-service checkbox, and *renew when fewer than N days* are left (30 by default).
- For each certificate: a name, its domains, and the webroot(s) where the HTTP-01 challenge file is written (local paths or UNC shares).
- Keys are ECDSA P-256. **Wildcards are not supported** (they need DNS-01), and each domain must reach its IIS site on port 80.

### Master IIS server
One server in your list is the *master*. On every sync:

1. CertSync connects to the master and exports each certificate from its store that has a private key and hasn't expired. With **Only certificates bound in IIS on the master** ticked (the default), it only takes certificates that a site on the master actually uses.
2. Each one is packed into a PFX protected by a one-time random password, kept in memory only.
3. Every server, the master included, gets the certificate imported (if missing), and every binding it covers and improves is switched to it.

Typical use: renew on one server by hand, and the rest follow. **The private key must be exportable on the master.** Non-exportable keys can't leave the master; see the option below.

### Also use newer certificates already installed on each server
A checkbox under the source options, **off by default**. When it's on, each server can also use certificates that are *already in its own store* (with a private key), with no import, export or copying between servers.

Typical uses:
- Someone imported the renewed certificate on a server by hand but didn't update every binding.
- The key is non-exportable, so the certificate can't be copied anywhere.

Leave it off if people import test certificates into server stores. Anything newer that covers a host name would be picked up.

## The Inbox: certificates you receive as files

Upload what the CA or your team sent: drag files onto the Inbox page, use **Choose files…**, or drop them into the configured drop folder.

| Format | Notes |
|---|---|
| `.pfx`, `.p12` | With or without a password |
| `.crt`, `.cer`, `.pem` | PEM or DER; may contain the chain too |
| `.p7b`, `.p7c` | PKCS#7 bundles |
| `.key` | PKCS#8, PKCS#1 `RSA PRIVATE KEY`, SEC1 `EC PRIVATE KEY`, or password-protected `ENCRYPTED PRIVATE KEY` |
| `.zip` | A CA download containing any of the above |

Every certificate is paired with its private key by **comparing public keys**, so names like `star_example_com.crt` and `private.key` don't need to match. Intermediates found alongside are used to complete the chain, and the result is deployed as a PFX.

| Status | Meaning |
|---|---|
| **ready** | Has its key and chain; can be deployed. |
| **needs key** | A certificate without its private key. Ask for the `.pfx` (and its password), or the `.key` created with the CSR. |
| **chain** | An intermediate or root certificate, used to complete chains. |
| **key only** | A private key whose certificate hasn't arrived yet (for example, after generating a CSR). |
| **error** | Couldn't be read: wrong password, unsupported legacy encryption, a corrupt file, … |

**Passwords**, tried in this order:
1. The password typed when uploading. It's stored next to the file, DPAPI-sealed.
2. In the drop folder, `name.pfx.password` for one file, or `password.txt` for the whole folder.
3. The **default password** in Settings.

**CSR (optional).** If you order certificates yourself, **Inbox → Generate CSR** creates a key (RSA 2048/3072/4096 or ECDSA P-256/P-384) and a CSR. You set the common name, SANs and organisation fields, then copy the CSR or save it as a file. The private key stays in CertSync, DPAPI-sealed. When the signed certificate comes back, upload it and it's paired with that key automatically.

## Syncing

### Matching rules
For every HTTPS binding on a server, CertSync picks the best candidate certificate:

- **What a binding must keep serving:** a binding with a host name (SNI) must keep serving that host name. An IP-only binding must keep serving every name on the certificate it has now.
- **Coverage:** the candidate must cover all of those names. Wildcards cover exactly one label (`*.example.com` covers `www.example.com`, but not `example.com` or `a.b.example.com`).
- **Validity:** the candidate must be valid for at least another day, and must already be valid (its *not before* date has passed).
- **Never downgrade:** the candidate must expire **later** than the binding's current certificate. If several qualify, the one that expires last wins.
- **Skipped:** Centralized Certificate Store (CCS) bindings, sites that aren't allowed for that server, and certificates *held* after a rollback.

### Choosing what changes
- **Per server, ahead of time:** **Servers → Edit**, then *All sites* or *Only the sites I select*. Choosing the second connects to the server and lists every site with an HTTPS binding as a checkbox (use **Load sites** / **Refresh list** to fetch it again, or type a site name if the server can't be reached yet). Sites you leave out are still monitored and alerted on; they're just never changed.
- **What is monitored** is separate: untick a site under *Sites to monitor* in the same window and it raises no expiry or missing-certificate alerts and doesn't count on the Dashboard. It stays listed as *Not monitored*. Use it for test or retired sites, since they can then expire without any warning. If a certificate is shared with a monitored site, you still get the alert, naming only the monitored sites.
- **Per sync:** the **Sync now…** review dialog lists every planned change with a checkbox. Only ticked bindings are applied.
- **Dry run:** **Settings → Dry run** makes every sync record what it *would* do, as *planned*, without touching IIS.

### What one deployment does on a server
1. Takes an IIS configuration backup, `CertSync-YYYYMMDD-HHMMSS`, keeping the last N (10 by default).
2. Imports the certificate into `LocalMachine\My` with its chain, *unless that thumbprint is already there with a key*. Keys are stored as non-exportable unless you enable **Import private keys as exportable**.
3. Re-adds each binding with the new certificate through `Microsoft.Web.Administration`, so HTTP.sys is updated. All of a server's changes are committed together.
4. Verifies each changed binding, and rolls back if verification fails (see below).
5. Optionally removes the replaced certificates from the store, and runs your post-deploy PowerShell.

No app pool recycle or `iisreset` is needed: HTTP.sys serves the new certificate to new connections immediately.

## Safety: verification, backups and rollback

- **Verification.** After switching, CertSync opens a TLS connection to each changed binding *on the server itself* (loopback, with the right SNI name and port) and checks the thumbprint that comes back. This is on by default.
- **Automatic rollback.** If any binding doesn't serve the new certificate, the server's bindings are put back on their previous certificates, a critical alert is raised, and the certificate is **held**, so later syncs don't keep retrying it. This is on by default.
- **IIS backups.** Each deployment starts with `appcmd add backup`. To restore one manually:
  ```powershell
  & "$env:windir\system32\inetsrv\appcmd.exe" restore backup "CertSync-20260101-120000"
  ```
- **History and manual rollback.** **Activity** lists every change set. **Roll back** puts each binding back on its previous certificate and holds the new one. **Release** lifts the hold so that certificate can be deployed again.
- **Removing old certificates** (off by default) keeps stores tidy, but makes rollback impossible, because the old certificate is gone.

## Scheduling and automatic sync

The engine runs a **cycle** 10 seconds after it starts, then every *Run every (minutes)* (60 by default):

1. **Scan** every server and endpoint, update the inventory, and raise or resolve alerts.
2. **Sync**, *only if* **Sync automatically on schedule** is ticked *and* a source other than None is set. An automatic sync has no review dialog. It applies everything the matching rules allow, within each server's allowed sites.

Automatic sync is **off by default**. Turn it on only if you're happy for changes to happen unattended; dry run plus alerts is a good middle ground.

**Scan** and **Sync now…** in the app run immediately. If a job is already running, the app tells you; wait a moment and try again.

The scheduler only runs while the engine runs: in standalone mode while the app is open, in service mode all the time.

## Alerts

What raises an alert:

| Category | Level | When |
|---|---|---|
| Expiry | warning / critical | A bound certificate is within the warning threshold, or within the critical threshold or past expiry |
| Unbound expiry | warning / critical | An unbound certificate is expiring (only if enabled) |
| Endpoint | warning / critical | An extra endpoint's certificate is expiring, or it can't be reached |
| Unreachable | warning | A server couldn't be scanned |
| Missing | critical | A binding points at a certificate that isn't in the store |
| Source | warning | The certificate source failed (bad file, ACME error, export failure, …) |
| Sync | critical | A deployment failed |
| Rollback | critical / warning | Verification failed and the change was rolled back, or a manual rollback happened |
| Deploy | info | A binding was updated |

Alerts are **de-duplicated** (the same problem stays one alert), **escalate** when they get worse, and **auto-resolve** when the condition disappears on the next scan. **Acknowledge** stops re-notification.

Channels, configured in **Settings → Alerts**:

| Channel | Details |
|---|---|
| **Email (SMTP)** | Host, port, TLS, from, comma-separated recipients, optional username and password. |
| **Webhook** | Microsoft Teams, Slack, or generic JSON, posted to a URL. |
| **Windows Event Log** | Application log, source `CertSync Manager`. Event ID **1000** info, **2000** warning, **3000** critical. On by default. |
| **Report** | An HTML and JSON report written after every scan (default `%ProgramData%\CertSync Manager\reports`). |

**Notify for** sets the lowest level that's *sent* (the Alerts page always shows everything). **Repeat unacknowledged alerts every N hours** (24 by default; 0 sends once) controls reminders.

## Managing remote servers (WinRM)

CertSync manages remote servers with `Invoke-Command`. On each target:

```powershell
Enable-PSRemoting -Force
```

In **Servers → Add server**, enter the host name (use the DNS name, not the IP, for Kerberos), and optionally a username and password, HTTPS (port 5986) and a custom port. **Test** checks the connection and lists the server's HTTPS bindings. `certsyncmgr check <host>` does the same from the command line.

**Domain-joined machine:** Kerberos works with the host name. Leave the username empty to use the account CertSync runs as, or enter `DOMAIN\user` and a password.

**Machine not in the domain (workgroup):** WinRM refuses to send credentials to a host it can't authenticate unless that host is in *TrustedHosts*. On the machine running CertSync, from an elevated prompt:

```powershell
Start-Service WinRM
Set-Item WSMan:\localhost\Client\TrustedHosts -Value 'web01.example.com' -Concatenate -Force
Get-Item WSMan:\localhost\Client\TrustedHosts    # check the list
```

Then enter the account as `DOMAIN\user` with its password in the server's settings.

**HTTPS listener:** tick *HTTPS* only if the server has a WinRM HTTPS listener on 5986 (`winrm enumerate winrm/config/listener`). Many servers only have HTTP on 5985, which is still encrypted for Kerberos/NTLM sessions.

## Nginx Proxy Manager

**Servers → Add server → Nginx Proxy Manager.** Enter the admin URL (for example `http://10.0.0.5:81`), a login email and its password. Every proxy, redirection and 404 host that has a certificate then shows up like an IIS binding, with the same matching rules, review dialog, dry run, alerts and rollback. Containers published through the proxy are covered this way without touching them.

A sync uploads the renewed certificate once, or reuses it if it's already there, and assigns it to each host it covers. A certificate must cover **all** of a host's names.

- **Let's Encrypt hosts are left alone.** Nginx Proxy Manager renews those itself.
- **All or nothing.** If one host can't be updated, the others go back to the certificate they had.
- **Checked live.** Each host is checked on port 443 of the admin URL's address, and rolled back if it serves something else. Hosts that couldn't be seen there before the change are reported as not checked.
- **Old certificates stay** in Nginx Proxy Manager so that rollback works. Delete them there when you no longer need them.

Give CertSync its own Nginx Proxy Manager user. Over a plain `http://` admin URL, the password and the certificate's private key cross the network unencrypted, so use `https://` or a trusted network.

## Linux and Docker hosts (SSH)

For plain nginx, Apache, HAProxy, or a container that serves HTTPS itself from mounted files. **Servers → Add server → Linux / Docker (SSH)**, then enter the host, user and private key, and one *certificate location* per app:

| Field | Example | Notes |
|---|---|---|
| **Name** | `Shop` | Shown as the site. |
| **Certificate file** | `/opt/shop/certs/fullchain.pem` | Must already exist: the names on the certificate in it are the names a new one must cover. |
| **Key file** | `/opt/shop/certs/privkey.pem` | Blank = the key goes into the certificate file (HAProxy style). |
| **Chain file** | | Blank = the certificate file gets the full chain. |
| **Reload command** | `docker restart shop` | Or `nginx -t && nginx -s reload`, `systemctl reload haproxy`, … |
| **Check address** | `shop.example.com:443` | Optional. Without it, nothing is checked live after the reload. |

Paths are on the **host**, not inside the container. For a bind mount, use the left-hand side of `-v /opt/shop/certs:/certs`.

On a deployment, CertSync copies the current files to `<file>.certsync-<time>`, rewrites them in place (so owner, permissions and Docker single-file mounts are kept), and runs the reload command. If the command fails, or the check address doesn't serve the new certificate, the old files are put back and the app is reloaded again. The number of copies kept follows **Settings → IIS config backups to keep**, with a minimum of one.

- The user needs to read and write those files and run the reload command. Otherwise turn on **sudo**, which needs passwordless sudo.
- The host key is remembered on first connection, in `ssh\known_hosts` in the data folder. A changed key is refused.
- The post-deployment script in Settings runs on IIS servers only.

## Standalone or Windows service

| | Standalone (default) | Windows service |
|---|---|---|
| Runs | While the app window is open | Always, including after sign-out and reboot |
| Engine | `certsyncmgr.exe run`, started hidden by the app and stopped when the app closes | The `CertSync Manager` service (automatic start, restart on failure) |
| Remote servers | As the signed-in admin, or with per-server credentials | As the service account, or with per-server credentials |

Switch in **Settings → How CertSync runs**. **Run as a Windows service…** installs and starts the service under LocalSystem, or under an account you enter:
- LocalSystem is enough for the local machine.
- For remote servers, use a domain account or a gMSA (`DOMAIN\name$`, no password) that is an administrator on them.

**Stop running as a service…** removes it again. The same is available from the CLI:

```powershell
certsyncmgr service install --account CORP\svc-certsync --password "…"
certsyncmgr service status
certsyncmgr service uninstall
```

## Command line

`certsyncmgr.exe` is the engine and a full CLI. Run it from an elevated prompt.

```text
certsync [--config <file>] [command]

ui                 Open the CertSync Manager desktop app
run                Run the scheduler and local API in the foreground
sync [--dry-run]   Deploy newer certificates from the configured source, then scan
scan               Check every server and endpoint; exit code 0 ok, 1 warning, 2 critical
check <host>       Test the connection to one server and list its HTTPS bindings
lookup <site>      Show which certificate a site serves and which server and IIS binding serve it
inbox              Show what the drop folder / uploads contain and whether each certificate has its key
history            List recent binding changes
rollback <id>      Put the bindings of change <id> back on their previous certificate
release <id>       Allow a rolled-back certificate to be deployed again
test-alert         Send a test alert to every enabled channel
config             Print the config and data folder locations
service install [--account DOMAIN\user --password ...]
service uninstall | start | stop | status
version
```

Examples:

```powershell
# Use from Task Scheduler or a monitoring system: exit code reflects the worst certificate
certsyncmgr scan; if ($LASTEXITCODE -ge 2) { Write-Warning "critical certificates" }

# See what a sync would change, without changing anything
certsyncmgr sync --dry-run

# Find which server, binding and certificate serve a site
certsyncmgr lookup https://shop.example.com:8443/

# Use a separate config and data folder (handy for testing)
certsyncmgr --config D:\certsync-test\config.toml scan
```

`certsyncmgr run` fails if port 7380 is already in use, which usually means the app or the service is already running.

## Configuration reference

Everything in the app is stored in `%ProgramData%\CertSync Manager\config.toml`. You can also edit it by hand. Secrets (passwords, webhook URL, API token) can be typed in plain text; they are sealed with DPAPI (`dpapi:…`) the next time CertSync loads the file.

```toml
endpoints = []                          # extra TLS endpoints, see below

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
token = "dpapi:…"                       # generated automatically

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

[[endpoints]]
host = "lb.example.com"
port = 443
sni = "www.example.com"                 # optional SNI name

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
```

## Data folder

`%ProgramData%\CertSync Manager\`

| Path | Contents |
|---|---|
| `config.toml` | Configuration (secrets DPAPI-sealed) |
| `state.json` | Last inventory, scan and sync results |
| `alerts.json` | Alert store |
| `history.json` | Change history and rollback holds |
| `inbox\` | Uploaded certificate files (and sealed passwords) |
| `requests\` | CSRs and their sealed private keys |
| `acme\` | ACME account key and issued certificates |
| `logs\` | `certsync.log` |
| `reports\` | HTML/JSON reports, when enabled |
| `run\` | Temporary request files for PowerShell calls |

The folder's ACL is reset to **SYSTEM**, **Administrators**, the service account (if any) and the installing user.

## Security model

- **Administrator only.** The app requires elevation (UAC). The data folder and config are readable only by SYSTEM, Administrators and the installing user.
- **Secrets at rest.** Passwords, the webhook URL, the API token, CSR keys and upload passwords are sealed with machine-scope DPAPI. They can only be decrypted on the same machine.
- **Local API.** The engine listens on `127.0.0.1:7380` by default. Every request needs the bearer token from the config, and every write also needs an `X-CertSync: 1` header. Paths outside `/api/` return 404. Uploads are limited to 40 MB, and file names are sanitised against path traversal. Don't expose the listen address to the network unless you understand the implications.
- **Private keys in transit.** Certificates moved to servers travel inside PFX blobs protected by a random one-time password, over the WinRM session. Master exports never touch the disk on the CertSync machine.
- **SSH keys.** Sealed in the config like passwords. While a connection is open, the key is also in a temporary file readable only by SYSTEM, Administrators and the account CertSync runs as.
- **Least change.** Defaults are monitor-only. Nothing changes until you choose a source, and automatic changes need an explicit opt-in.
- **PFX compatibility.** PFX files CertSync builds use 3DES/SHA1 so older Windows Server versions can import them. They're only used in transit.

## FAQ and troubleshooting

**Do I need to recycle the app pool or run `iisreset` after a certificate change?**
No. HTTPS certificates are held by HTTP.sys, not by the app pool; new connections get the new certificate immediately. You'd only need a restart if your *application code* loads the certificate itself (for example, by thumbprint, for signing or client authentication). Use the post-deploy script for that.

**"export failed (is the private key exportable?)" with the master source.**
The certificate was imported with a non-exportable key, so it can't be copied off the master. Either get a PFX from whoever issued it and use the Inbox, or, if the certificate is already on the server whose bindings need it, enable **Also use newer certificates already installed on each server**.

**The review dialog is empty.**
Nothing qualifies. Check these in order:
- Is a source selected (not None)?
- Does the Inbox show the certificate as *ready* (not *needs key*)?
- Does it cover the binding's host name? A wildcard covers exactly one label.
- Does it expire later than the current certificate?
- Is the site allowed in **Servers → Edit**?
- Is the certificate held in **Activity**?

**"Another job is running" when I click Sync now….**
A scheduled scan or sync is in progress, often the one that runs 10 seconds after the engine starts. Wait a moment and try again.

**A sync changed things I didn't approve.**
**Sync automatically on schedule** is on, so scheduled cycles apply changes without review. Turn it off, or tick **Dry run** to only record what would happen.

**A server shows "Access is denied" or "must run as administrator".**
- For this machine, start the app elevated.
- For a remote server, the account must be a local administrator there.
- For a workgroup machine, add the server to TrustedHosts (see [WinRM](#managing-remote-servers-winrm)).

**WinRM: "The WinRM client cannot process the request… TrustedHosts".**
The machine running CertSync isn't in the domain, or you used an IP address. Use the DNS name, and add it to TrustedHosts.

**WinRM: connection to port 5986 fails.**
The server has no HTTPS listener. Untick *HTTPS* to use 5985.

**Verification failed and the change was rolled back.**
Open the change in **Activity**: its detail shows which binding failed the check and why. Common causes:
- Another binding with the same `IP:port` but no SNI shadows the host name.
- A load balancer or proxy terminates TLS in front of the server.
- The certificate's chain is incomplete on the server.

**SmartScreen says "Windows protected your PC".**
The release executables aren't code-signed, so SmartScreen doesn't recognise them yet. Click **More info → Run anyway**, after checking the zip against its `.sha256` file. See [Install](#install).

**Find a site says the server couldn't be identified.**
The address has no reverse DNS name, or it points at something in front of IIS (a load balancer or proxy) that says so in its `Server` header. Add the IIS server by its own name in **Servers**, scan, and look the site up again. A proxy that passes IIS's header through looks like IIS, so check a suggested server with **Test** before saving it.

**Where are the logs?**
`%ProgramData%\CertSync Manager\logs\certsync.log`, plus the Windows Event Log (Application, source `CertSync Manager`) if enabled.

## Building from source

You need Rust (stable, edition 2024) on Windows x64 with the MSVC toolchain.

```powershell
winget install Rustlang.Rustup
rustup default stable

git clone https://github.com/syedjoharabbas/CertSync-Manager.git
cd CertSync-Manager
cargo build --release
```

Output:

- `target\release\CertSyncManager.exe`: the desktop app. Its manifest requests administrator rights.
- `target\release\certsyncmgr.exe`: the engine, service and CLI.

The release profile is tuned for size (`opt-level = "z"`, LTO, a single codegen unit, stripped symbols).

```powershell
cargo test                         # unit tests (planner, wildcard matching, key parsing, PFX, intake, config, …)
cargo clippy --all-targets -- -D warnings
```

Running the app from a non-elevated terminal triggers a UAC prompt, because of the manifest.

## Releasing

Releases are built by GitHub Actions (free for public repositories):

1. Bump `version` in `Cargo.toml` and commit.
2. Tag and push:
   ```powershell
   git tag v0.3.0
   git push origin v0.3.0
   ```
3. The **Release** workflow checks that the tag matches `Cargo.toml`, runs the tests, builds both executables, and publishes `CertSync-Manager-v0.3.0-windows-x64.zip` with a `.sha256` file and generated release notes.

The **CI** workflow runs clippy and the tests on every push to `main` and on every pull request.

## Project layout

```text
src/
  lib.rs          crate root
  main.rs         certsyncmgr.exe: CLI entry point
  util.rs         logging, time, random tokens, parallel map
  config.rs       config model, defaults, validation, data folder paths and ACL
  secret.rs       machine-scope DPAPI seal / reveal
  ps.rs           runs the embedded PowerShell scripts locally or with Invoke-Command
  ps/*.ps1        inventory, deploy, rollback, export, probe, lookup, notify (+ shared prelude)
  iis.rs          inventory and deploy calls, binding-matching planner
  npm.rs          Nginx Proxy Manager API client
  ssh.rs          Linux/Docker certificate files over ssh.exe
  targets.rs      picks IIS, Nginx Proxy Manager or SSH for each server
  lookup.rs       "Find a site": live TLS check, DNS and reverse lookup, binding search
  keys.rs         PEM/DER/PKCS#1/PKCS#8/SEC1/PKCS#7/zip parsing, key and CSR generation
  pfx.rs          PFX read/write and X.509 details
  requests.rs     CSRs created in CertSync
  intake.rs       reads received files and pairs certificates with keys
  history.rs      change history and rollback holds
  alerts.rs       alert store (dedup, escalation, auto-resolve) and channels
  acme.rs         minimal RFC 8555 client (HTTP-01)
  sources.rs      folder / master / ACME sources
  engine.rs       scheduler, scan, sync, verification, state and reports
  web.rs          local HTTP API used by the desktop app
  service.rs      Windows service install / run / control
  gui/            CertSyncManager.exe: egui desktop app
    main.rs       window setup
    app.rs        app state, navigation, top bar, toasts
    backend.rs    starts or attaches to the engine (standalone / service)
    board.rs      Dashboard: server strip and site tiles
    client.rs     API client
    pages.rs      Certificates, Inbox, Servers, Alerts, Activity
    review.rs     "Sync now…" review dialog
    find.rs       "Find a site" dialog
    settings.rs   Settings page
    theme.rs      palette, typography, widgets
build.rs          embeds the administrator manifest into CertSyncManager.exe
```

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
