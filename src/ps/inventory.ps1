$certs = @{}
foreach ($sn in (@($a.store, 'WebHosting') | Select-Object -Unique)) {
    try {
        $st = New-Object System.Security.Cryptography.X509Certificates.X509Store($sn, 'LocalMachine')
        $st.Open('ReadOnly, OpenExistingOnly')
        foreach ($c in $st.Certificates) {
            if (-not $certs.ContainsKey($c.Thumbprint)) { $certs[$c.Thumbprint] = Get-CsCert $c $sn }
        }
        $st.Close()
    } catch { }
}

$bindings = New-Object System.Collections.ArrayList
$sm = Get-CsIis
$iis = $null -ne $sm
if ($sm) {
    try {
        foreach ($site in (Get-CsSites $sm)) {
            foreach ($b in $site.Bindings) {
                if ($b.Protocol -ne 'https') { continue }
                $flags = 0
                try { $flags = [int]$b.SslFlags } catch { }
                [void]$bindings.Add([ordered]@{
                    site       = "$($site.Name)"
                    binding    = "$($b.BindingInformation)"
                    host       = "$($b.Host)"
                    thumbprint = (Get-CsHash $b)
                    store      = "$($b.CertificateStoreName)"
                    sni        = (($flags -band 1) -ne 0)
                    ccs        = (($flags -band 2) -ne 0)
                })
            }
        }
    } finally { $sm.Dispose() }
}

Out-CsJson ([ordered]@{
    ok       = $true
    computer = "$env:COMPUTERNAME"
    iis      = $iis
    bindings = $bindings
    certs    = @($certs.Values)
})
