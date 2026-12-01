<#
.SYNOPSIS
    Connectivity and protection checks from a Windows client behind the firewall.

.DESCRIPTION
    Runs the selected checks and prints PASS/FAIL per check and a summary.
    The exit code is the number of failed checks.

    Checks (-Tests):
      Tcp4, Tcp6     TCP connect to port 443 over IPv4 / IPv6         (Tcp  = both)
      Dns4, Dns6     A / AAAA lookup through the configured resolver  (Dns  = both)
      Blocked        every -BlockedTargets entry must NOT be reachable
      EicarHttp, EicarHttps  EICAR test file download                 (Eicar = both)
      Ips            http://testmynids.org/uid/index.html (IPS signature trigger)
      Sni            TLS handshake with a blocked SNI must fail, a control SNI must work
      All            everything above (default)

    Eicar, Ips and Sni expect a block by default. Use -Expect Allow to take a
    baseline before the protection is switched on.

.PARAMETER BlockedTargets
    Targets that must be blocked: "https://host/path" or "http://..." (HTTP
    request), "host:port", "[v6addr]:port" or "1.2.3.4:port" (TCP connect), or
    a bare host (TCP 443).

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File windows-checks.ps1

.EXAMPLE
    .\windows-checks.ps1 -Tests Blocked -BlockedTargets 'tcp.example:22','https://blocked.example/'

.EXAMPLE
    .\windows-checks.ps1 -Tests Eicar,Ips -Expect Allow
#>
[CmdletBinding()]
param(
    [ValidateSet('All', 'Tcp', 'Tcp4', 'Tcp6', 'Dns', 'Dns4', 'Dns6', 'Blocked',
                 'Eicar', 'EicarHttp', 'EicarHttps', 'Ips', 'Sni')]
    [string[]]$Tests = @('All'),
    [string]$Ipv4Target = '1.1.1.1',
    [string]$Ipv6Target = '2606:4700:4700::1111',
    [int]$Port = 443,
    [string]$DnsName = 'www.google.com',
    [string]$DnsServer = '',
    [string[]]$BlockedTargets = @(),
    [string]$BlockPagePattern = '',
    [string]$EicarHttpUrl = 'http://www.eicar.org/download/eicar.com.txt',
    [string]$EicarHttpsUrl = 'https://secure.eicar.org/eicar.com.txt',
    [string]$IpsUrl = 'http://testmynids.org/uid/index.html',
    [string]$SniBlockedHost = 'www.example.net',
    [string]$SniAllowedHost = 'www.example.com',
    [string]$SniConnectAddress = '',
    [ValidateSet('Block', 'Allow')]
    [string]$Expect = 'Block',
    [int]$TimeoutSec = 5
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$script:Results = New-Object System.Collections.ArrayList
$CurlErrors = @{ 6 = 'cannot resolve host'; 7 = 'connect failed'; 28 = 'timeout';
                 35 = 'TLS handshake failed'; 52 = 'empty reply'; 56 = 'connection reset' }

function Test-Selected([string]$Name, [string]$Group) {
    return ($Tests -contains 'All') -or ($Tests -contains $Name) -or ($Group -and ($Tests -contains $Group))
}

function Add-Result([string]$Name, [bool]$Pass, [string]$Detail) {
    $status = if ($Pass) { 'PASS' } else { 'FAIL' }
    $color = if ($Pass) { 'Green' } else { 'Red' }
    Write-Host ('[{0}] {1,-34} {2}' -f $status, $Name, $Detail) -ForegroundColor $color
    [void]$script:Results.Add([pscustomobject]@{ Test = $Name; Result = $status; Detail = $Detail })
}

# a blocked check passes when the outcome matches -Expect
function Add-ExpectResult([string]$Name, [bool]$Blocked, [string]$Detail) {
    $wanted = ($Expect -eq 'Block')
    $what = if ($Blocked) { 'blocked' } else { 'allowed' }
    Add-Result $Name ($Blocked -eq $wanted) ("{0} (expected {1}): {2}" -f $what, $Expect.ToLower(), $Detail)
}

function Resolve-Address([string]$Target, [Net.Sockets.AddressFamily]$Family) {
    $ip = $null
    if ([Net.IPAddress]::TryParse($Target, [ref]$ip)) {
        return $ip
    }
    $found = [Net.Dns]::GetHostAddresses($Target) | Where-Object { $_.AddressFamily -eq $Family } | Select-Object -First 1
    if (-not $found) {
        throw "no $Family address for $Target"
    }
    return $found
}

# returns $null on success, the error text otherwise
function Test-Tcp([string]$Target, [int]$TcpPort, [Net.Sockets.AddressFamily]$Family) {
    $client = $null
    try {
        $address = Resolve-Address $Target $Family
        $client = New-Object Net.Sockets.TcpClient($address.AddressFamily)
        $async = $client.BeginConnect($address, $TcpPort, $null, $null)
        if (-not $async.AsyncWaitHandle.WaitOne($TimeoutSec * 1000)) {
            return "timeout connecting to ${address}:$TcpPort"
        }
        $client.EndConnect($async)
        return $null
    } catch {
        $e = $_.Exception
        while ($e.InnerException) { $e = $e.InnerException }
        return $e.Message
    } finally {
        if ($client) { $client.Close() }
    }
}

# HTTP GET via curl.exe (Windows 10 1803+), else Invoke-WebRequest
function Get-Web([string]$Url) {
    $curl = Get-Command curl.exe -ErrorAction SilentlyContinue
    if ($curl) {
        # no stderr redirect: with ErrorAction Stop, PowerShell 5.1 turns it into an exception
        $output = & $curl.Source -s -L -k -m $TimeoutSec -w "`n%{http_code}" $Url | Out-String
        $lines = $output.TrimEnd() -split "`n"
        $code = $lines[-1].Trim()
        $body = ($lines | Select-Object -SkipLast 1) -join "`n"
        if ($LASTEXITCODE -ne 0) {
            $reason = $CurlErrors[$LASTEXITCODE]
            if (-not $reason) { $reason = 'failed' }
            return @{ Ok = $false; Status = $code; Content = $body; Error = "curl exit ${LASTEXITCODE}: $reason" }
        }
        return @{ Ok = ($code -match '^2'); Status = $code; Content = $body; Error = '' }
    }
    try {
        $response = Invoke-WebRequest -Uri $Url -UseBasicParsing -TimeoutSec $TimeoutSec -MaximumRedirection 5
        return @{ Ok = $true; Status = [string]$response.StatusCode; Content = [string]$response.Content; Error = '' }
    } catch {
        return @{ Ok = $false; Status = ''; Content = ''; Error = $_.Exception.Message }
    }
}

function Test-BlockedTarget([string]$Target) {
    if ($Target -match '^https?://') {
        $web = Get-Web $Target
        if (-not $web.Ok) {
            return $true, "request failed: $($web.Error) $($web.Status)".Trim()
        }
        if ($BlockPagePattern -and $web.Content -match $BlockPagePattern) {
            return $true, "block page (HTTP $($web.Status))"
        }
        return $false, "HTTP $($web.Status)"
    }
    $hostName = $Target
    $tcpPort = 443
    if ($Target -match '^\[(.+)\]:(\d+)$' -or $Target -match '^([^:]+):(\d+)$') {
        $hostName = $Matches[1]
        $tcpPort = [int]$Matches[2]
    }
    $ip = $null
    $families = @([Net.Sockets.AddressFamily]::InterNetwork, [Net.Sockets.AddressFamily]::InterNetworkV6)
    if ([Net.IPAddress]::TryParse($hostName, [ref]$ip)) {
        $families = @($ip.AddressFamily)
    }
    # blocked only when no address family gets through
    $details = @()
    foreach ($family in $families) {
        $err = Test-Tcp $hostName $tcpPort $family
        if (-not $err) {
            return $false, "TCP $tcpPort connected over $family"
        }
        $details += $err
    }
    return $true, ($details -join '; ')
}

# returns $null when the handshake works, the error text otherwise
function Test-TlsHandshake([string]$Sni, [string]$ConnectTo) {
    $client = $null
    try {
        $target = if ($ConnectTo) { $ConnectTo } else { $Sni }
        $client = New-Object Net.Sockets.TcpClient
        $async = $client.BeginConnect($target, 443, $null, $null)
        if (-not $async.AsyncWaitHandle.WaitOne($TimeoutSec * 1000)) {
            return 'TCP timeout'
        }
        $client.EndConnect($async)
        $client.ReceiveTimeout = $TimeoutSec * 1000
        $client.SendTimeout = $TimeoutSec * 1000
        # only the handshake matters here, not who signed the certificate
        $accept = [Net.Security.RemoteCertificateValidationCallback] { $true }
        $tls = New-Object Net.Security.SslStream($client.GetStream(), $false, $accept)
        $tls.AuthenticateAsClient($Sni, $null, [Security.Authentication.SslProtocols]::Tls12, $false)
        return $null
    } catch {
        $e = $_.Exception
        while ($e.InnerException) { $e = $e.InnerException }
        return $e.Message
    } finally {
        if ($client) { $client.Close() }
    }
}

Write-Host ("Client checks on {0}, {1}" -f $env:COMPUTERNAME, (Get-Date -Format s))

if (Test-Selected 'Tcp4' 'Tcp') {
    $err = Test-Tcp $Ipv4Target $Port ([Net.Sockets.AddressFamily]::InterNetwork)
    Add-Result "IPv4 TCP $Port $Ipv4Target" (-not $err) $(if ($err) { $err } else { 'connected' })
}
if (Test-Selected 'Tcp6' 'Tcp') {
    $err = Test-Tcp $Ipv6Target $Port ([Net.Sockets.AddressFamily]::InterNetworkV6)
    Add-Result "IPv6 TCP $Port $Ipv6Target" (-not $err) $(if ($err) { $err } else { 'connected' })
}

foreach ($dns in @(@('Dns4', 'A'), @('Dns6', 'AAAA'))) {
    if (-not (Test-Selected $dns[0] 'Dns')) { continue }
    $type = $dns[1]
    try {
        $query = @{ Name = $DnsName; Type = $type; DnsOnly = $true; NoHostsFile = $true; QuickTimeout = $true }
        if ($DnsServer) { $query.Server = $DnsServer }
        $answers = @(Resolve-DnsName @query | Where-Object { $_.Type -eq $type } | ForEach-Object { $_.IPAddress })
        Add-Result "DNS $type $DnsName" ($answers.Count -gt 0) $(if ($answers.Count) { $answers -join ', ' } else { 'no answer' })
    } catch {
        Add-Result "DNS $type $DnsName" $false $_.Exception.Message
    }
}

if (Test-Selected 'Blocked' '') {
    if (-not $BlockedTargets) {
        Write-Host '[SKIP] Blocked: no -BlockedTargets given' -ForegroundColor Yellow
    }
    foreach ($target in $BlockedTargets) {
        $outcome = Test-BlockedTarget $target
        Add-Result "Blocked $target" $outcome[0] $outcome[1]
    }
}

foreach ($eicar in @(@('EicarHttp', $EicarHttpUrl), @('EicarHttps', $EicarHttpsUrl))) {
    if (-not (Test-Selected $eicar[0] 'Eicar')) { continue }
    # fetched into memory only; the signature string is what a clean download contains
    $web = Get-Web $eicar[1]
    $clean = $web.Ok -and ($web.Content -match 'EICAR-STANDARD-ANTIVIRUS-TEST-FILE')
    $detail = if ($clean) { "file received (HTTP $($web.Status))" } elseif ($web.Ok) { "replaced content (HTTP $($web.Status))" } else { $web.Error }
    Add-ExpectResult "$($eicar[0]) $($eicar[1])" (-not $clean) $detail
}

if (Test-Selected 'Ips' '') {
    $web = Get-Web $IpsUrl
    $passed = $web.Ok -and ($web.Content -match 'uid=0\(root\)')
    $detail = if ($passed) { 'response received' } elseif ($web.Ok) { "unexpected response (HTTP $($web.Status))" } else { $web.Error }
    Add-ExpectResult "IPS $IpsUrl" (-not $passed) $detail
}

if (Test-Selected 'Sni' '') {
    $err = Test-TlsHandshake $SniAllowedHost ''
    Add-Result "TLS control SNI $SniAllowedHost" (-not $err) $(if ($err) { $err } else { 'handshake ok' })
    $err = Test-TlsHandshake $SniBlockedHost $SniConnectAddress
    $via = if ($SniConnectAddress) { " via $SniConnectAddress" } else { '' }
    Add-ExpectResult "TLS SNI $SniBlockedHost$via" ([bool]$err) $(if ($err) { $err } else { 'handshake ok' })
}

$failed = @($script:Results | Where-Object { $_.Result -eq 'FAIL' }).Count
Write-Host ''
Write-Host 'Summary'
$script:Results | Format-Table -AutoSize Test, Result, Detail | Out-String -Width 200 | Write-Host
$color = if ($failed) { 'Red' } else { 'Green' }
Write-Host ("{0} checks, {1} passed, {2} failed" -f $script:Results.Count, ($script:Results.Count - $failed), $failed) -ForegroundColor $color
exit $failed
