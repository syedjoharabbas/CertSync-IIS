# Troubleshooting

**No changes are listed when syncing**

Check that:

- a certificate source is selected in *Settings*,
- the certificate is shown as *ready* on the *Inbox* page,
- it covers the site's host name and expires later than the current certificate,
- the site is selected under *Servers > Edit*, and
- the certificate is not on hold after a rollback. Holds are shown on the *Activity* page and can be released there.

**A certificate is shown as "needs key"**

The file does not contain the private key. Request the PFX and its password, or the `.key` file created with the signing request.

**The master server reports that a private key cannot be exported**

The certificate was imported there without an exportable key. Upload the original PFX instead, or enable *Also use newer certificates already installed on each server*.

**WinRM: TrustedHosts error**

The machine running CertSync is not in the server's domain, or the server was added by IP address. Use the DNS name and add it to TrustedHosts as described in the [README](../README.md#iis).

**WinRM: access denied**

The account must be a local administrator on the server. To manage the local machine, start CertSync as administrator.

**WinRM: connection to port 5986 fails**

The server has no HTTPS listener. Clear *WinRM over HTTPS* to use port 5985.

**A change was rolled back automatically**

The site did not serve the new certificate. The reason is shown on the *Activity* page. Common causes are a load balancer that terminates TLS in front of the server, or another binding on the same address and port without a host name.

**SSH: the server did not accept the key**

Check the user name and `authorized_keys`. Keys with a passphrase are not supported.

**SSH: the host key has changed**

If the change is expected, remove the server's line from `ssh/known_hosts` in the data folder.

**Is an application pool restart needed after a change?**

No. IIS uses the new certificate for new connections immediately. A restart is needed only if the application itself loads the certificate, in which case use the post-deployment script.

**Where is the log?**

In `logs/certsync.log` in the [data folder](configuration.md). For Docker, use `docker logs certsync`.
