$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
# PS 5.1 serialises arrays as {"value":[],"Count":n} when this type data is loaded.
Remove-TypeData System.Array -ErrorAction SilentlyContinue

function Get-CsNames($c) {
    $names = New-Object System.Collections.Generic.List[string]
    foreach ($ext in $c.Extensions) {
        if ($ext.Oid.Value -ne '2.5.29.17') { continue }
        foreach ($part in ($ext.Format($true) -split "`r?`n|,\s*")) {
            if ($part -match '^\s*DNS[^=:]*[=:]\s*(.+?)\s*$' -and -not $names.Contains($Matches[1])) { $names.Add($Matches[1]) }
        }
    }
    $cn = $c.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
    if ($cn -and $cn -notmatch '\s' -and $cn.Contains('.') -and -not $names.Contains($cn)) { $names.Add($cn) }
    $names.ToArray()
}

function Get-CsCert($c, $store) {
    [ordered]@{
        thumbprint      = "$($c.Thumbprint)"
        subject         = "$($c.Subject)"
        issuer          = "$($c.Issuer)"
        friendly_name   = "$($c.FriendlyName)"
        dns_names       = @(Get-CsNames $c)
        not_before      = ([DateTimeOffset]$c.NotBefore).ToUnixTimeSeconds()
        not_after       = ([DateTimeOffset]$c.NotAfter).ToUnixTimeSeconds()
        has_private_key = [bool]$c.HasPrivateKey
        store           = "$store"
    }
}

function Get-CsIis {
    $dll = Join-Path $env:windir 'System32\inetsrv\Microsoft.Web.Administration.dll'
    if (-not (Test-Path -LiteralPath $dll)) { return $null }
    [void][System.Reflection.Assembly]::LoadFrom($dll)
    New-Object Microsoft.Web.Administration.ServerManager
}

# The Sites property swallows access errors and returns $null; the getter method surfaces them.
function Get-CsSites($sm) {
    try { , $sm.get_Sites() }
    catch {
        $inner = if ($_.Exception.InnerException) { $_.Exception.InnerException.Message } else { $_.Exception.Message }
        throw "Cannot read IIS configuration ($($inner.Trim() -replace '\s+', ' ')). CertSync must run as an administrator on this server."
    }
}

function Get-CsHash($b) {
    if ($b.CertificateHash -and $b.CertificateHash.Length -gt 0) { [BitConverter]::ToString($b.CertificateHash).Replace('-', '') } else { '' }
}

function Out-CsJson($o) { ConvertTo-Json -InputObject $o -Depth 8 -Compress }

function ConvertTo-CsHashBytes([string]$hex) {
    $h = [byte[]]::new($hex.Length / 2)
    for ($i = 0; $i -lt $h.Length; $i++) { $h[$i] = [Convert]::ToByte($hex.Substring($i * 2, 2), 16) }
    , $h
}

# Rebinds each {site, binding, thumbprint}; returns {site, binding, old}. Caller commits.
function Set-CsBindings($sm, $changes, [string]$store) {
    $done = New-Object System.Collections.ArrayList
    $sites = Get-CsSites $sm
    foreach ($ch in @($changes)) {
        $site = $sites[[string]$ch.site]
        if (-not $site) { throw "site '$($ch.site)' not found" }
        $b = $null
        foreach ($x in $site.Bindings) { if ($x.Protocol -eq 'https' -and $x.BindingInformation -eq $ch.binding) { $b = $x; break } }
        if (-not $b) { throw "binding '$($ch.binding)' not found on site '$($ch.site)'" }
        $old = Get-CsHash $b
        $flags = $null
        try { $flags = $b.SslFlags } catch { }
        $hash = ConvertTo-CsHashBytes ([string]$ch.thumbprint)
        # Replacing the binding (rather than editing certificateHash) makes IIS rewrite the HTTP.sys SSL entry.
        [void]$site.Bindings.Remove($b)
        if ($null -ne $flags) { [void]$site.Bindings.Add([string]$ch.binding, $hash, $store, $flags) }
        else { [void]$site.Bindings.Add([string]$ch.binding, $hash, $store) }
        [void]$done.Add([ordered]@{ site = "$($ch.site)"; binding = "$($ch.binding)"; old = $old })
    }
    , $done
}

function Get-CsRemoteCert([string]$target, [int]$port, [string]$sni, [int]$timeoutMs) {
    $ip = $null
    $family = [System.Net.Sockets.AddressFamily]::InterNetwork
    if ([System.Net.IPAddress]::TryParse($target, [ref]$ip)) { $family = $ip.AddressFamily }
    $tcp = New-Object System.Net.Sockets.TcpClient($family)
    try {
        $iar = $tcp.BeginConnect($target, $port, $null, $null)
        if (-not $iar.AsyncWaitHandle.WaitOne($timeoutMs)) { throw 'connection timed out' }
        $tcp.EndConnect($iar)
        $accept = [System.Net.Security.RemoteCertificateValidationCallback] { $true }
        $ssl = New-Object System.Net.Security.SslStream($tcp.GetStream(), $false, $accept)
        $ssl.ReadTimeout = $timeoutMs
        $ssl.WriteTimeout = $timeoutMs
        try { $ssl.AuthenticateAsClient($sni, $null, [System.Security.Authentication.SslProtocols]0, $false) }
        catch [System.ArgumentException] { $ssl.AuthenticateAsClient($sni, $null, [System.Security.Authentication.SslProtocols]::Tls12, $false) }
        $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($ssl.RemoteCertificate)
        $ssl.Dispose()
        $cert
    } finally { $tcp.Close() }
}

# Connects to each binding on this server and checks the certificate HTTP.sys actually serves.
function Test-CsBindings($checks) {
    $states = @{}
    $sm = Get-CsIis
    try { foreach ($s in (Get-CsSites $sm)) { try { $states[$s.Name] = "$($s.State)" } catch { $states[$s.Name] = 'Unknown' } } } finally { $sm.Dispose() }
    $results = New-Object System.Collections.ArrayList
    foreach ($c in @($checks)) {
        $r = [ordered]@{ site = "$($c.site)"; binding = "$($c.binding)"; ok = $false; served = ''; error = '' }
        if ($states[[string]$c.site] -ne 'Started') {
            $r.ok = $true; $r.error = "site is $($states[[string]$c.site]); not verified"
            [void]$results.Add($r); continue
        }
        $info = [string]$c.binding
        $i = $info.LastIndexOf(':'); $hostName = $info.Substring($i + 1); $rest = $info.Substring(0, $i)
        $j = $rest.LastIndexOf(':'); $port = [int]$rest.Substring($j + 1); $ip = $rest.Substring(0, $j).Trim('[', ']')
        if ($ip -eq '*' -or $ip -eq '') { $ip = '127.0.0.1' } elseif ($ip -eq '::') { $ip = '::1' }
        $sni = if ($hostName) { $hostName } else { 'localhost' }
        for ($try = 1; $try -le 4; $try++) {
            try {
                $r.served = (Get-CsRemoteCert $ip $port $sni 8000).Thumbprint
                $r.error = ''
                if ($r.served -eq ([string]$c.expect).ToUpperInvariant()) { $r.ok = $true; break }
                $r.error = "serving $($r.served) instead of $($c.expect)"
            } catch { $r.error = "TLS handshake failed: $($_.Exception.Message)" }
            Start-Sleep -Milliseconds 750
        }
        [void]$results.Add($r)
    }
    , $results
}

function Backup-CsIis([int]$keep) {
    if ($keep -le 0) { return '' }
    $appcmd = Join-Path $env:windir 'System32\inetsrv\appcmd.exe'
    if (-not (Test-Path -LiteralPath $appcmd)) { return '' }
    $name = 'CertSync-' + (Get-Date -Format 'yyyyMMdd-HHmmss')
    & $appcmd add backup $name | Out-Null
    $ours = @(& $appcmd list backup 2>$null | ForEach-Object { if ($_ -match '"(CertSync-[^"]+)"') { $Matches[1] } } | Sort-Object)
    if ($ours.Count -gt $keep) { $ours[0..($ours.Count - $keep - 1)] | ForEach-Object { & $appcmd delete backup $_ | Out-Null } }
    $name
}
