$X509 = 'System.Security.Cryptography.X509Certificates'
$bound = @{}
if ($a.only_bound) {
    $sm = Get-CsIis
    if ($sm) {
        try {
            foreach ($site in (Get-CsSites $sm)) {
                foreach ($b in $site.Bindings) {
                    if ($b.Protocol -eq 'https') { $h = Get-CsHash $b; if ($h) { $bound[$h] = $true } }
                }
            }
        } finally { $sm.Dispose() }
    }
}

$items = New-Object System.Collections.ArrayList
$st = New-Object "$X509.X509Store"($a.store, 'LocalMachine')
$st.Open('ReadOnly')
try {
    foreach ($c in $st.Certificates) {
        if (-not $c.HasPrivateKey) { continue }
        if ($a.only_bound -and -not $bound.ContainsKey($c.Thumbprint)) { continue }
        if ($c.NotAfter -lt (Get-Date)) { continue }
        $item = [ordered]@{ thumbprint = "$($c.Thumbprint)"; subject = "$($c.Subject)"; pfx_b64 = ''; error = '' }
        try {
            $chain = New-Object "$X509.X509Chain"
            $chain.ChainPolicy.RevocationMode = 'NoCheck'
            [void]$chain.Build($c)
            $coll = New-Object "$X509.X509Certificate2Collection"
            [void]$coll.Add($c)
            foreach ($el in $chain.ChainElements) {
                $ec = $el.Certificate
                if ($ec.Thumbprint -ne $c.Thumbprint -and $ec.Subject -ne $ec.Issuer) { [void]$coll.Add($ec) }
            }
            $item.pfx_b64 = [Convert]::ToBase64String($coll.Export('Pfx', [string]$a.password))
        } catch { $item.error = "export failed (is the private key exportable?): $($_.Exception.Message)" }
        [void]$items.Add($item)
    }
} finally { $st.Close() }

Out-CsJson ([ordered]@{ ok = $true; computer = "$env:COMPUTERNAME"; items = $items })
