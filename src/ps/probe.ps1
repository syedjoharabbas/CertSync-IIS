$results = New-Object System.Collections.ArrayList
foreach ($t in @($a.targets)) {
    $r = [ordered]@{ host = "$($t.host)"; port = [int]$t.port; sni = "$($t.sni)"; ok = $false; error = ''; cert = $null }
    try {
        $name = if ($t.sni) { [string]$t.sni } else { [string]$t.host }
        $r.cert = Get-CsCert (Get-CsRemoteCert ([string]$t.host) ([int]$t.port) $name ([int]$a.timeout_ms)) 'remote'
        $r.ok = $true
    } catch {
        $r.error = "$($_.Exception.Message)"
    }
    [void]$results.Add($r)
}
Out-CsJson ([ordered]@{ ok = $true; results = $results })
