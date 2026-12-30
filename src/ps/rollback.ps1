$changes = @($a.changes)
$st = New-Object System.Security.Cryptography.X509Certificates.X509Store($a.store, 'LocalMachine')
$st.Open('ReadOnly')
try {
    foreach ($ch in $changes) {
        if (-not $ch.thumbprint) { throw "binding '$($ch.binding)' had no certificate before the change; nothing to restore" }
        if ($st.Certificates.Find('FindByThumbprint', [string]$ch.thumbprint, $false).Count -eq 0) {
            throw "previous certificate $($ch.thumbprint) is no longer in the $($a.store) store (removed after the change?)"
        }
    }
} finally { $st.Close() }

$res = [ordered]@{ ok = $true; iis_backup = ''; restored = $null; verify = @(); verify_error = '' }
try { $res.iis_backup = Backup-CsIis ([int]$a.backups) } catch { }
$sm = Get-CsIis
if (-not $sm) { throw 'IIS is not installed on this server' }
try {
    $res.restored = Set-CsBindings $sm $changes ([string]$a.store)
    $sm.CommitChanges()
} finally { $sm.Dispose() }

if ($a.verify) {
    $res.verify = Test-CsBindings @($changes | ForEach-Object { @{ site = $_.site; binding = $_.binding; expect = $_.thumbprint } })
    $res.verify_error = (@($res.verify | Where-Object { -not $_.ok }) | ForEach-Object { "$($_.site) $($_.binding): $($_.error)" }) -join '; '
}
Out-CsJson $res
