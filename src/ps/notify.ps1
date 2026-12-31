if ($a.mail) {
    $m = $a.mail
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $p = @{
        SmtpServer  = [string]$m.smtp_host
        Port        = [int]$m.port
        From        = [string]$m.from
        To          = @($m.to)
        Subject     = [string]$m.subject
        Body        = [string]$m.body
        BodyAsHtml  = $true
        Encoding    = [System.Text.Encoding]::UTF8
        ErrorAction = 'Stop'
    }
    if ($m.use_ssl) { $p.UseSsl = $true }
    if ($m.username) {
        $sec = ConvertTo-SecureString ([string]$m.password) -AsPlainText -Force
        $p.Credential = New-Object System.Management.Automation.PSCredential([string]$m.username, $sec)
    }
    Send-MailMessage @p -WarningAction SilentlyContinue
}

if ($a.events) {
    $src = 'CertSync Manager'
    $exists = $false
    try { $exists = [System.Diagnostics.EventLog]::SourceExists($src) } catch { }
    if (-not $exists) { New-EventLog -LogName Application -Source $src }
    foreach ($e in @($a.events)) {
        Write-EventLog -LogName Application -Source $src -EntryType ([string]$e.type) -EventId ([int]$e.id) -Message ([string]$e.message)
    }
}

Out-CsJson @{ ok = $true }
