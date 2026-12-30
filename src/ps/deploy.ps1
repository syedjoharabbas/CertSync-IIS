$X509 = 'System.Security.Cryptography.X509Certificates'
$thumb = "$($a.thumbprint)".ToUpperInvariant()
$res = [ordered]@{
    ok           = $true
    imported     = $false
    updated      = (New-Object System.Collections.ArrayList)
    removed      = (New-Object System.Collections.ArrayList)
    warnings     = (New-Object System.Collections.ArrayList)
    verify       = (New-Object System.Collections.ArrayList)
    rolled_back  = $false
    verify_error = ''
    iis_backup   = ''
    hook         = ''
}

$store = New-Object "$X509.X509Store"($a.store, 'LocalMachine')
$store.Open('ReadWrite')
try {
    $existing = $store.Certificates.Find('FindByThumbprint', $thumb, $false)
    if ($existing.Count -eq 0 -or -not $existing[0].HasPrivateKey) {
        $flags = [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]'MachineKeySet, PersistKeySet'
        if ($a.exportable) { $flags = $flags -bor [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::Exportable }
        $coll = New-Object "$X509.X509Certificate2Collection"
        $coll.Import([Convert]::FromBase64String($a.pfx_b64), "$($a.password)", $flags)
        $leaf = $null
        foreach ($c in $coll) { if ($c.Thumbprint -eq $thumb) { $leaf = $c } }
        if (-not $leaf) { throw "PFX does not contain certificate $thumb" }
        if (-not $leaf.HasPrivateKey) { throw "certificate $thumb in PFX has no private key" }
        if ($a.friendly_name) { $leaf.FriendlyName = "$($a.friendly_name)" }
        $store.Add($leaf)
        $ca = New-Object "$X509.X509Store"('CA', 'LocalMachine')
        $ca.Open('ReadWrite')
        foreach ($c in $coll) { if ($c.Thumbprint -ne $thumb -and $c.Subject -ne $c.Issuer) { $ca.Add($c) } }
        $ca.Close()
        $res.imported = $true
    }
} finally { $store.Close() }

$changes = @($a.changes | ForEach-Object { @{ site = $_.site; binding = $_.binding; thumbprint = $thumb } })
if ($changes.Count -gt 0) {
    try { $res.iis_backup = Backup-CsIis ([int]$a.backups) } catch { [void]$res.warnings.Add("IIS config backup failed: $($_.Exception.Message)") }
    $sm = Get-CsIis
    if (-not $sm) { throw 'IIS (Microsoft.Web.Administration) is not installed on this server' }
    try {
        $res.updated = Set-CsBindings $sm $changes ([string]$a.store)
        $sm.CommitChanges()
    } finally { $sm.Dispose() }

    if ($a.verify) {
        $res.verify = Test-CsBindings @($res.updated | ForEach-Object { @{ site = $_.site; binding = $_.binding; expect = $thumb } })
        $bad = @($res.verify | Where-Object { -not $_.ok })
        if ($bad.Count -gt 0) {
            $res.verify_error = ($bad | ForEach-Object { "$($_.site) $($_.binding): $($_.error)" }) -join '; '
            if ($a.auto_rollback) {
                $back = @($res.updated | Where-Object { $_.old } | ForEach-Object { @{ site = $_.site; binding = $_.binding; thumbprint = $_.old } })
                if ($back.Count -gt 0) {
                    $sm = Get-CsIis
                    try { [void](Set-CsBindings $sm $back ([string]$a.store)); $sm.CommitChanges() } finally { $sm.Dispose() }
                    $res.rolled_back = $true
                }
            }
        }
    } else {
        Start-Sleep -Milliseconds 500
        foreach ($u in $res.updated) {
            $info = $u.binding
            $i = $info.LastIndexOf(':'); $hostName = $info.Substring($i + 1); $rest = $info.Substring(0, $i)
            $j = $rest.LastIndexOf(':'); $port = $rest.Substring($j + 1); $ip = $rest.Substring(0, $j)
            if ($hostName) { $q = "hostnameport=$($hostName):$port" }
            else { if ($ip -eq '*' -or $ip -eq '') { $ip = '0.0.0.0' }; $q = "ipport=$($ip):$port" }
            $netsh = (& netsh.exe http show sslcert $q 2>&1 | Out-String)
            if ($netsh -notmatch $thumb) { [void]$res.warnings.Add("HTTP.sys entry for $q does not show $thumb yet; check the binding in IIS Manager") }
        }
    }

    if ($a.remove_old -and -not $res.rolled_back -and -not $res.verify_error) {
        $sm = Get-CsIis
        $stillBound = @{}
        try {
            foreach ($site in (Get-CsSites $sm)) { foreach ($b in $site.Bindings) { $h = Get-CsHash $b; if ($h) { $stillBound[$h] = $true } } }
        } finally { $sm.Dispose() }
        $store = New-Object "$X509.X509Store"($a.store, 'LocalMachine')
        $store.Open('ReadWrite')
        try {
            foreach ($old in ($res.updated | ForEach-Object { $_.old } | Where-Object { $_ -and $_ -ne $thumb } | Select-Object -Unique)) {
                if ($stillBound.ContainsKey($old)) { continue }
                foreach ($c in $store.Certificates.Find('FindByThumbprint', $old, $false)) { $store.Remove($c); [void]$res.removed.Add($old) }
            }
        } finally { $store.Close() }
    }
}

if ($a.hook -and -not $res.rolled_back -and ($res.imported -or $res.updated.Count -gt 0)) {
    try {
        $Thumbprint = $thumb
        $Updated = $res.updated
        $res.hook = (& ([scriptblock]::Create([string]$a.hook)) 2>&1 | Out-String).Trim()
    } catch { $res.hook = "hook failed: $($_.Exception.Message)" }
    if ($res.hook.Length -gt 2000) { $res.hook = $res.hook.Substring(0, 2000) }
}

Out-CsJson $res
