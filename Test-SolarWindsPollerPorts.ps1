<#
.SYNOPSIS
    Tests the network ports of a SolarWinds poller based on its role.

.DESCRIPTION
    Prompts for an IP/hostname and a poller type, then tests exactly the ports that the
    SolarWinds Port Requirements document lists for that role:

        MPE = Main Polling Engine
        APE = Additional Polling Engine  (the APE table)
        AWS = Additional Web Server      (the Additional web server table)

    Source: https://documentation.solarwinds.com/en/success_center/orionplatform/content/core-solarwinds-port-requirements.htm

    Every port is tested against the host it actually talks to:
        Inbound ports  -> the poller (Target)
        1433 / 1434    -> the SQL Server
        5671 / 17777   -> the main poller (APE and AWS only, outbound)
        161 (SNMP)     -> a sample monitored device

    UDP ports are tested by default (use -SkipUdp to disable). UDP has no handshake, so a
    silent port is reported as "Open|Filtered" (INFO); only an ICMP "port unreachable" proves it is closed.

    Ports the doc marks Local / Internal only (17732, 17733) must not be opened in the firewall,
    so they are listed as SKIP and not tested.

    NOTE: Outbound tests (SQL, main poller, SNMP device) run from THIS machine. For results that
    reflect the poller's own firewall path, run the script ON the poller.

.PARAMETER Target
    IP address or hostname of the poller. Prompted if omitted.

.PARAMETER PollerType
    MPE, APE or AWS. Prompted if omitted.

.PARAMETER SqlServer
    SQL Server host/IP for ports 1433 (TCP) and 1434 (UDP). Prompted if omitted; Enter to skip.

.PARAMETER MainPoller
    Main poller host/IP for outbound 5671 and 17777 (APE/AWS only). Prompted if omitted; Enter to skip.

.PARAMETER SnmpDevice
    A monitored device IP for the outbound SNMP test on UDP 161. Prompted if omitted; Enter to skip.

.PARAMETER TimeoutMs
    Per-port timeout in milliseconds. Default 3000.

.PARAMETER SkipUdp
    Do not probe UDP ports. (A 1-byte datagram is sent per UDP probe, which may leave a junk
    entry in syslog/trap logs on 162/514.)

.PARAMETER ExportCsv
    Optional path to export results as CSV.

.EXAMPLE
    .\Test-SolarWindsPollerPorts.ps1

.EXAMPLE
    .\Test-SolarWindsPollerPorts.ps1 -Target ape01 -PollerType APE -SqlServer sql01 -MainPoller mpe01 -SnmpDevice 10.0.0.1

.EXAMPLE
    # No prompts for the optional hosts (empty string = skip)
    .\Test-SolarWindsPollerPorts.ps1 -Target aws01 -PollerType AWS -SqlServer '' -MainPoller ''
#>
#Requires -Version 5.1
[CmdletBinding()]
param(
    [string]$Target,
    [ValidateSet('MPE', 'APE', 'AWS')]
    [string]$PollerType,
    [string]$SqlServer,
    [string]$MainPoller,
    [string]$SnmpDevice,
    [int]$TimeoutMs = 3000,
    [switch]$SkipUdp,
    [string]$ExportCsv
)

# ----------------------------------------------------------------------------
# Port definitions (from the SolarWinds Port Requirements doc)
# ----------------------------------------------------------------------------
$PortNames = @{
    80    = 'HTTP (Web Console)'
    161   = 'SNMP polling'
    162   = 'SNMP traps'
    443   = 'HTTPS (Web Console)'
    514   = 'Syslog'
    1433  = 'SQL Server (TDS)'
    1434  = 'SQL Server Browser'
    4369  = 'Messaging discovery'
    5671  = 'Inter-service messaging'
    17732 = 'Certificate management'
    17733 = 'Job Engine v3 collector'
    17734 = 'Feature Service'
    17735 = 'Message Bus (HA status)'
    17774 = 'SWIS REST API'
    17777 = 'Platform services'
    17778 = 'Agent communication'
    25672 = 'Messaging sync (HA)'
}

function New-PortDef {
    param(
        [int]$Port,
        [ValidateSet('TCP', 'UDP')][string]$Protocol,
        [ValidateSet('Inbound', 'Outbound', 'Local')][string]$Direction,
        [ValidateSet('Target', 'Sql', 'MainPoller', 'Device', 'None')][string]$Dest,
        [ValidateSet('Required', 'Optional')][string]$Importance,
        [string]$Description
    )
    $name = $PortNames[$Port]
    if (-not $name) { $name = "Port $Port" }
    [pscustomobject]@{
        Port        = $Port
        Name        = $name
        Protocol    = $Protocol
        Direction   = $Direction
        Dest        = $Dest
        Importance  = $Importance
        Description = $Description
    }
}

# Direction is from the poller's point of view. Dest = which host the test is aimed at.
$PortDefs = @{
    MPE = @(
        (New-PortDef 443   TCP Inbound  Target Required 'HTTPS web console')
        (New-PortDef 80    TCP Inbound  Target Optional 'HTTP web console (not recommended by SolarWinds)')
        (New-PortDef 5671  TCP Inbound  Target Required 'Messaging between SolarWinds Platform services')
        (New-PortDef 17734 TCP Inbound  Target Required 'Feature Service secure communication with clients')
        (New-PortDef 17777 TCP Inbound  Target Required 'Communication between SolarWinds Platform services')
        (New-PortDef 17735 TCP Inbound  Target Optional 'HA pool status REST endpoint')
        (New-PortDef 17774 TCP Inbound  Target Optional 'SWIS REST endpoint')
        (New-PortDef 17778 TCP Inbound  Target Optional 'Agent communication (only if agents are used)')
        (New-PortDef 4369  TCP Inbound  Target Optional 'Messaging discovery - must be open for High Availability')
        (New-PortDef 25672 TCP Inbound  Target Optional 'Message sync - must be open for High Availability')
        (New-PortDef 162   UDP Inbound  Target Required 'Receive SNMP trap messages')
        (New-PortDef 514   UDP Inbound  Target Optional 'Receive syslog messages')
        (New-PortDef 161   UDP Outbound Device Required 'SNMP requests to monitored devices')
        (New-PortDef 1433  TCP Outbound Sql    Required 'Communication with the SQL Server')
        (New-PortDef 1434  UDP Outbound Sql    Optional 'Communication with SQL Server Browser')
    )
    # Additional polling engine table
    APE = @(
        (New-PortDef 161   UDP Outbound Device     Required 'SNMP requests to devices and receiving SNMP responses')
        (New-PortDef 162   UDP Inbound  Target     Required 'Receiving trap messages from devices')
        (New-PortDef 1433  TCP Outbound Sql        Required 'Communication with the Microsoft SQL Server')
        (New-PortDef 1434  UDP Outbound Sql        Optional 'Communication with SQL Server Browser')
        (New-PortDef 5671  TCP Outbound MainPoller Required 'Messaging between SolarWinds Platform services')
        (New-PortDef 17732 TCP Local    None       Optional 'Management of certificates (local only)')
        (New-PortDef 17733 TCP Local    None       Optional 'Job Engine v3 / collector (internal only)')
        (New-PortDef 17774 TCP Inbound  Target     Optional 'SWIS REST API endpoint')
        (New-PortDef 17777 TCP Inbound  Target     Required 'Platform services (inbound)')
        (New-PortDef 17777 TCP Outbound MainPoller Required 'Platform services (outbound)')
    )
    # Additional web server table
    AWS = @(
        (New-PortDef 80    TCP Inbound  Target     Optional 'Web console over HTTP (not recommended by SolarWinds)')
        (New-PortDef 443   TCP Inbound  Target     Required 'Default https binding')
        (New-PortDef 1433  TCP Outbound Sql        Required 'Communication with the Microsoft SQL Server')
        (New-PortDef 1434  UDP Outbound Sql        Optional 'Communication with SQL Server Browser')
        (New-PortDef 5671  TCP Outbound MainPoller Required 'Messaging between SolarWinds Platform services')
        (New-PortDef 17732 TCP Local    None       Optional 'Management of certificates (local only)')
        (New-PortDef 17774 TCP Inbound  Target     Optional 'SWIS REST endpoint')
        (New-PortDef 17777 TCP Inbound  Target     Required 'Platform services (inbound)')
        (New-PortDef 17777 TCP Outbound MainPoller Required 'Platform services (outbound)')
    )
}

$RoleNames = @{
    MPE = 'Main Polling Engine'
    APE = 'Additional Polling Engine'
    AWS = 'Additional Web Server'
}

$DestNames = @{
    Sql        = 'SQL Server'
    MainPoller = 'main poller'
    Device     = 'SNMP device'
}

# ----------------------------------------------------------------------------
# Helpers
# ----------------------------------------------------------------------------
function Resolve-HostAddress {
    param([string]$Name)
    $ip = $null
    if ([System.Net.IPAddress]::TryParse($Name, [ref]$ip)) { return $ip }
    try { $addrs = [System.Net.Dns]::GetHostAddresses($Name) } catch { return $null }
    $v4 = $addrs | Where-Object { $_.AddressFamily -eq 'InterNetwork' } | Select-Object -First 1
    if ($v4) { return $v4 }
    return ($addrs | Select-Object -First 1)
}

function Test-IsLocalHost {
    param([System.Net.IPAddress]$Address)
    if ([System.Net.IPAddress]::IsLoopback($Address)) { return $true }
    try { $local = [System.Net.Dns]::GetHostAddresses([System.Net.Dns]::GetHostName()) } catch { return $false }
    return [bool]($local | Where-Object { $_.Equals($Address) })
}

function Get-InnerException {
    param($ErrorRecord)
    $ex = $ErrorRecord.Exception
    while ($ex.InnerException) { $ex = $ex.InnerException }
    return $ex
}

function Test-TcpPort {
    param([System.Net.IPAddress]$Address, [int]$Port, [int]$TimeoutMs)

    $client = New-Object System.Net.Sockets.TcpClient($Address.AddressFamily)
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        $iar = $client.BeginConnect($Address, $Port, $null, $null)
        if (-not $iar.AsyncWaitHandle.WaitOne($TimeoutMs, $false)) {
            return [pscustomobject]@{ Status = 'Timeout'; Ms = $null; Detail = 'No response (likely firewall drop)' }
        }
        try {
            $client.EndConnect($iar)
            $sw.Stop()
            return [pscustomobject]@{ Status = 'Open'; Ms = [int]$sw.ElapsedMilliseconds; Detail = '' }
        }
        catch {
            $ex = Get-InnerException $_
            if ($ex -is [System.Net.Sockets.SocketException] -and
                $ex.SocketErrorCode -eq [System.Net.Sockets.SocketError]::ConnectionRefused) {
                return [pscustomobject]@{ Status = 'Refused'; Ms = $null; Detail = 'Host reachable, nothing listening' }
            }
            return [pscustomobject]@{ Status = 'Error'; Ms = $null; Detail = $ex.Message }
        }
    }
    catch {
        $ex = Get-InnerException $_
        return [pscustomobject]@{ Status = 'Error'; Ms = $null; Detail = $ex.Message }
    }
    finally {
        $client.Close()
    }
}

function Test-UdpPort {
    param([System.Net.IPAddress]$Address, [int]$Port, [int]$TimeoutMs)

    $udp = New-Object System.Net.Sockets.UdpClient($Address.AddressFamily)
    try {
        $udp.Client.ReceiveTimeout = $TimeoutMs
        $udp.Connect($Address, $Port)
        $payload = [byte[]]@(0)
        [void]$udp.Send($payload, $payload.Length)
        $ep = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
        try {
            [void]$udp.Receive([ref]$ep)
            return [pscustomobject]@{ Status = 'Open'; Ms = $null; Detail = 'Received a reply' }
        }
        catch {
            $ex = Get-InnerException $_
            if ($ex -is [System.Net.Sockets.SocketException]) {
                switch ($ex.SocketErrorCode) {
                    'ConnectionReset'   { return [pscustomobject]@{ Status = 'Closed'; Ms = $null; Detail = 'ICMP port unreachable received' } }
                    'ConnectionRefused' { return [pscustomobject]@{ Status = 'Closed'; Ms = $null; Detail = 'ICMP port unreachable received' } }
                    'TimedOut'          { return [pscustomobject]@{ Status = 'Open|Filtered'; Ms = $null; Detail = 'No reply - cannot confirm; verify on the host' } }
                }
            }
            return [pscustomobject]@{ Status = 'Error'; Ms = $null; Detail = $ex.Message }
        }
    }
    catch {
        $ex = Get-InnerException $_
        return [pscustomobject]@{ Status = 'Error'; Ms = $null; Detail = $ex.Message }
    }
    finally {
        $udp.Close()
    }
}

function Get-Outcome {
    param([string]$Status, [string]$Importance)
    switch ($Status) {
        'Open'          { return 'PASS' }
        'Open|Filtered' { return 'INFO' }
        'Skipped'       { return 'SKIP' }
        default         { if ($Importance -eq 'Required') { return 'FAIL' } else { return 'WARN' } }
    }
}

$script:Results = New-Object System.Collections.Generic.List[object]

function Invoke-PortChecks {
    param([object[]]$Ports, [hashtable]$Dest)

    $colors = @{ PASS = 'Green'; FAIL = 'Red'; WARN = 'Yellow'; INFO = 'Cyan'; SKIP = 'DarkGray' }

    foreach ($p in $Ports) {
        $addr = $null
        $label = ''
        if ($p.Dest -ne 'None' -and $Dest.ContainsKey($p.Dest)) {
            $addr = $Dest[$p.Dest].Address
            $label = $Dest[$p.Dest].Label
        }

        if ($p.Direction -eq 'Local') {
            $r = [pscustomobject]@{ Status = 'Skipped'; Ms = $null; Detail = 'Local/internal only - must not be opened in the firewall' }
        }
        elseif (-not $addr) {
            $r = [pscustomobject]@{ Status = 'Skipped'; Ms = $null; Detail = "No $($DestNames[$p.Dest]) provided" }
        }
        elseif ($p.Protocol -eq 'UDP' -and $SkipUdp) {
            $r = [pscustomobject]@{ Status = 'Skipped'; Ms = $null; Detail = 'UDP skipped (-SkipUdp)' }
        }
        elseif ($p.Protocol -eq 'UDP') {
            $r = Test-UdpPort -Address $addr -Port $p.Port -TimeoutMs $TimeoutMs
        }
        else {
            $r = Test-TcpPort -Address $addr -Port $p.Port -TimeoutMs $TimeoutMs
        }

        $outcome = Get-Outcome -Status $r.Status -Importance $p.Importance
        $dirTag = switch ($p.Direction) { 'Inbound' { 'IN ' } 'Outbound' { 'OUT' } default { 'LOC' } }

        $script:Results.Add([pscustomobject]@{
            Direction = $p.Direction; Target = $label; Port = $p.Port; Name = $p.Name; Protocol = $p.Protocol
            Importance = $p.Importance; Status = $r.Status; Outcome = $outcome
            Ms = $r.Ms; Detail = $r.Detail; Description = $p.Description
        })

        $extra = ''
        if ($r.Ms -ne $null) { $extra = ' ({0} ms)' -f $r.Ms }
        elseif ($r.Detail)   { $extra = ' - ' + $r.Detail }
        $where = ''
        if ($label) { $where = ' -> ' + $label }

        Write-Host ('[{0}] {1} {2,5}/{3}  {4,-25} {5,-8} {6}{7}{8}' -f $outcome, $dirTag, $p.Port, $p.Protocol, $p.Name, $p.Importance, $r.Status, $where, $extra) -ForegroundColor $colors[$outcome]
    }
}

function Read-OptionalHost {
    param([string]$Prompt)
    $v = Read-Host $Prompt
    if ($v) { return $v.Trim() }
    return ''
}

# ----------------------------------------------------------------------------
# Gather input
# ----------------------------------------------------------------------------
Write-Host ''
Write-Host '=== SolarWinds Poller Port Test ===' -ForegroundColor Cyan

if (-not $Target) {
    $Target = Read-Host 'Enter the IP address or hostname of the SolarWinds poller'
}
$Target = $Target.Trim()
if (-not $Target) { Write-Error 'No target supplied.'; exit 2 }

if (-not $PollerType) {
    Write-Host ''
    Write-Host '  [1] MPE - Main Polling Engine'
    Write-Host '  [2] APE - Additional Polling Engine'
    Write-Host '  [3] AWS - Additional Web Server'
    while (-not $PollerType) {
        $choice = (Read-Host 'Select poller type (1-3 or MPE/APE/AWS)').Trim().ToUpper()
        switch -Regex ($choice) {
            '^(1|MPE)$' { $PollerType = 'MPE' }
            '^(2|APE)$' { $PollerType = 'APE' }
            '^(3|AWS)$' { $PollerType = 'AWS' }
            default     { Write-Host 'Invalid choice, try again.' -ForegroundColor Yellow }
        }
    }
}

# Hosts for the outbound ports (Enter to skip; passing -Param '' also skips the prompt)
if (-not $PSBoundParameters.ContainsKey('SqlServer')) {
    $SqlServer = Read-OptionalHost 'SQL Server host/IP for ports 1433/1434 (Enter to skip)'
}
if ($PollerType -ne 'MPE' -and -not $PSBoundParameters.ContainsKey('MainPoller')) {
    $MainPoller = Read-OptionalHost 'Main poller host/IP for outbound 5671/17777 (Enter to skip)'
}
if (-not $PSBoundParameters.ContainsKey('SnmpDevice')) {
    $SnmpDevice = Read-OptionalHost 'Monitored device IP for SNMP UDP 161 (Enter to skip)'
}

# ----------------------------------------------------------------------------
# Resolve hosts
# ----------------------------------------------------------------------------
$address = Resolve-HostAddress -Name $Target
if (-not $address) {
    Write-Error "Could not resolve '$Target'."
    exit 2
}

$dest = @{ Target = @{ Label = $Target; Address = $address } }

foreach ($entry in @(
        @{ Key = 'Sql';        Value = $SqlServer;  Text = 'SQL Server' },
        @{ Key = 'MainPoller'; Value = $(if ($PollerType -ne 'MPE') { $MainPoller } else { '' }); Text = 'main poller' },
        @{ Key = 'Device';     Value = $SnmpDevice; Text = 'SNMP device' })) {
    if ($entry.Value) {
        $ip = Resolve-HostAddress -Name $entry.Value
        if ($ip) { $dest[$entry.Key] = @{ Label = $entry.Value; Address = $ip } }
        else { Write-Host ("Could not resolve {0} '{1}' - its ports will be skipped." -f $entry.Text, $entry.Value) -ForegroundColor Red }
    }
}

Write-Host ''
Write-Host ('Target      : {0} ({1})' -f $Target, $address)
Write-Host ('Poller type : {0} - {1}' -f $PollerType, $RoleNames[$PollerType])
Write-Host ('Tested from : {0}' -f $env:COMPUTERNAME)
Write-Host ('Timeout     : {0} ms per port' -f $TimeoutMs)

try {
    $ping = New-Object System.Net.NetworkInformation.Ping
    $reply = $ping.Send($address, 2000)
    if ($reply.Status -eq 'Success') {
        Write-Host ('ICMP ping   : reply in {0} ms' -f $reply.RoundtripTime) -ForegroundColor Green
    }
    else {
        Write-Host ('ICMP ping   : {0} (ICMP may simply be blocked; continuing)' -f $reply.Status) -ForegroundColor Yellow
    }
}
catch {
    Write-Host 'ICMP ping   : failed (continuing)' -ForegroundColor Yellow
}

if (-not (Test-IsLocalHost -Address $address) -and ($dest.Count -gt 1)) {
    Write-Host ''
    Write-Host ("NOTE: Outbound (OUT) tests run from {0}, not from the poller. Run the script on {1} for results that reflect its own firewall path." -f $env:COMPUTERNAME, $Target) -ForegroundColor Yellow
}

# ----------------------------------------------------------------------------
# Run checks
# ----------------------------------------------------------------------------
Write-Host ''
Write-Host "--- $PollerType port tests (IN = to the poller, OUT = from the poller) ---" -ForegroundColor Cyan
Invoke-PortChecks -Ports $PortDefs[$PollerType] -Dest $dest

# ----------------------------------------------------------------------------
# Summary
# ----------------------------------------------------------------------------
$pass = @($script:Results | Where-Object Outcome -eq 'PASS').Count
$fail = @($script:Results | Where-Object Outcome -eq 'FAIL').Count
$warn = @($script:Results | Where-Object Outcome -eq 'WARN').Count
$info = @($script:Results | Where-Object Outcome -eq 'INFO').Count
$skip = @($script:Results | Where-Object Outcome -eq 'SKIP').Count

Write-Host ''
Write-Host '=== Summary ===' -ForegroundColor Cyan
Write-Host ('PASS: {0}   FAIL (required): {1}   WARN (optional closed): {2}   INFO (UDP unverified): {3}   SKIPPED: {4}' -f $pass, $fail, $warn, $info, $skip)

if ($fail -gt 0) {
    Write-Host ''
    Write-Host 'Required ports failing:' -ForegroundColor Red
    $script:Results | Where-Object Outcome -eq 'FAIL' | ForEach-Object {
        Write-Host ('  {0} {1}:{2}/{3} {4} - {5} ({6})' -f $_.Direction, $_.Target, $_.Port, $_.Protocol, $_.Name, $_.Status, $_.Description) -ForegroundColor Red
    }
    Write-Host ''
    Write-Host 'Timeout usually means a firewall is dropping traffic; Refused means the host is reachable but the service is not listening.' -ForegroundColor DarkGray
}
else {
    Write-Host 'All required ports tested are reachable.' -ForegroundColor Green
}

if ($skip -gt 0) {
    Write-Host 'Skipped ports were not tested (local-only ports, or no host was provided for them).' -ForegroundColor DarkGray
}

if ($ExportCsv) {
    try {
        $script:Results | Export-Csv -Path $ExportCsv -NoTypeInformation -Encoding UTF8
        Write-Host "Results exported to $ExportCsv" -ForegroundColor DarkGray
    }
    catch {
        Write-Host "Could not export CSV: $($_.Exception.Message)" -ForegroundColor Red
    }
}

if ($fail -gt 0) { exit 1 } else { exit 0 }
