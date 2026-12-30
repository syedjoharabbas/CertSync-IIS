param([string]$RequestPath)
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
try {
    $req = [System.IO.File]::ReadAllText($RequestPath, [System.Text.Encoding]::UTF8) | ConvertFrom-Json
    Remove-Item -LiteralPath $RequestPath -Force -ErrorAction SilentlyContinue
    $sb = [scriptblock]::Create($req.script)
    if ($req.local) {
        $out = & $sb $req.args
    } else {
        $p = @{ ComputerName = $req.host; ScriptBlock = $sb; ArgumentList = @(, $req.args); ErrorAction = 'Stop' }
        if ($req.use_ssl) { $p.UseSSL = $true }
        if ($req.port -gt 0) { $p.Port = [int]$req.port }
        if ($req.username) {
            $sec = ConvertTo-SecureString $req.password -AsPlainText -Force
            $p.Credential = New-Object System.Management.Automation.PSCredential($req.username, $sec)
        }
        $out = Invoke-Command @p
    }
    '@@CERTSYNC@@' + (@($out) | Where-Object { $_ -is [string] } | Select-Object -Last 1)
} catch {
    $msg = $_.Exception.Message
    '@@CERTSYNC@@' + (ConvertTo-Json -InputObject @{ ok = $false; error = "$msg" } -Compress)
}
