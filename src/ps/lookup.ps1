function Get-CsErrorText($e) {
    $x = $e
    while ($x -is [System.Management.Automation.MethodInvocationException] -and $x.InnerException) { $x = $x.InnerException }
    ("$($x.Message)" -replace '\s+', ' ').Trim()
}

$name = [string]$a.host
$ports = @($a.ports | ForEach-Object { [int]$_ })
$timeout = [int]$a.timeout_ms
$budget = [int]$a.budget_ms
if ($budget -le 0) { $budget = 35000 }
$clock = [System.Diagnostics.Stopwatch]::StartNew()
function Get-CsTimeLeft { $budget - [int]$clock.ElapsedMilliseconds }

function Get-CsServerHeader([string]$url, [int]$ms) {
    $req = [System.Net.HttpWebRequest]::Create([System.Uri]$url)
    $req.Method = 'HEAD'
    $req.AllowAutoRedirect = $false
    $req.KeepAlive = $false
    $req.Timeout = $ms
    $req.ReadWriteTimeout = $ms
    $req.UserAgent = 'CertSync-Manager'
    try { $resp = $req.GetResponse() }
    catch {
        $x = $_.Exception
        while ($x -and -not ($x -is [System.Net.WebException])) { $x = $x.InnerException }
        if (-not $x -or -not $x.Response) { throw }
        $resp = $x.Response
    }
    try { "$($resp.Headers['Server'])" } finally { $resp.Close() }
}

$addresses = New-Object System.Collections.ArrayList
$dnsError = ''
try {
    if ($a.resolve) {
        $found = @([System.Net.Dns]::GetHostAddresses($name))
        $v4 = @($found | Where-Object { $_.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork })
        $v6 = @($found | Where-Object { $_.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork })
        foreach ($ip in ($v4 + $v6)) {
            $s = $ip.ToString()
            if (-not $addresses.Contains($s)) { [void]$addresses.Add($s) }
        }
        if ($addresses.Count -eq 0) { $dnsError = 'no addresses found' }
    } else {
        [void]$addresses.Add([System.Net.IPAddress]::Parse($name).ToString())
    }
} catch { $dnsError = Get-CsErrorText $_.Exception }

$reverse = New-Object System.Collections.ArrayList
foreach ($ip in $addresses) {
    $ptr = ''
    if ((Get-CsTimeLeft) -gt 0) {
        try {
            $entry = [System.Net.Dns]::GetHostEntry([System.Net.IPAddress]::Parse([string]$ip))
            if ($entry.HostName -and $entry.HostName -ne [string]$ip) { $ptr = [string]$entry.HostName }
        } catch { }
    }
    [void]$reverse.Add([ordered]@{ ip = [string]$ip; name = $ptr })
}

$probes = New-Object System.Collections.ArrayList
$server = ''
if ($addresses.Count -gt 0) {
    $ip = [string]$addresses[0]
    $headPort = 0
    foreach ($p in $ports) {
        $r = [ordered]@{ port = $p; ip = $ip; ok = $false; error = ''; cert = $null }
        $left = Get-CsTimeLeft
        if ($left -le 0) {
            $r.error = 'skipped: time limit reached'
        } else {
            try {
                $r.cert = Get-CsCert (Get-CsRemoteCert $ip $p $name ([Math]::Min($timeout, $left))) 'remote'
                $r.ok = $true
                if ($headPort -eq 0) { $headPort = $p }
            } catch { $r.error = Get-CsErrorText $_.Exception }
        }
        [void]$probes.Add($r)
    }

    if ($headPort -gt 0 -and (Get-CsTimeLeft) -gt 0) {
        [System.Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }
        $urlHost = if ($name.Contains(':')) { '[' + $name + ']' } else { $name }
        $url = 'https://' + $urlHost + ':' + $headPort + '/'
        try {
            try { [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]'Tls, Tls11, Tls12, Tls13' }
            catch { [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]'Tls, Tls11, Tls12' }
            $server = Get-CsServerHeader $url ([Math]::Min(6000, (Get-CsTimeLeft)))
        } catch {
            $x = $_.Exception
            while ($x -and -not ($x -is [System.Net.WebException])) { $x = $x.InnerException }
            $tls = $x -and @('SecureChannelFailure', 'SendFailure', 'ReceiveFailure') -contains "$($x.Status)"
            $left = Get-CsTimeLeft
            if ($tls -and $left -gt 0) {
                try {
                    [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]::Tls12
                    $server = Get-CsServerHeader $url ([Math]::Min(6000, $left))
                } catch { }
            }
        }
    }
}

Out-CsJson ([ordered]@{
    ok            = $true
    addresses     = $addresses
    dns_error     = $dnsError
    reverse       = $reverse
    probes        = $probes
    server_header = $server
})
