#requires -RunAsAdministrator
<#
 Elevated MANUAL split-tunnel check (AC12 on Windows). Prints PASS/FAIL per step; exits 1 on any FAIL.
 Prereqs:
   - target\debug\proxyline.exe (`cargo build -p proxyline`); the WinDivert driver is embedded and written
     next to it on first capture start.
   - -BaseConfig: a config.toml holding a working live upstream and a pool named -Pool (create it once via
     `proxyline import` + TUI/GUI). Its [capture] table and an empty `rules = []` are replaced; it must
     not hold [[rules]] tables.
 Steps: 1 firewall allow rule (scoped to the redirect port); 2 curl-proxied.exe copy; 3-4 include mode
 app rule -> pool; 5 api.ipify.org -> Direct above the app rule; 6 exclude mode; 7 non-reflected connect to the
 redirect port is refused; 8 (manual) LAN host + Chrome.
#>
param(
    [Parameter(Mandatory)][string]$BaseConfig,
    [string]$Pool = 'live',
    [int]$RedirectPort = 18080,
    [string]$ProxylineExe = (Join-Path $PSScriptRoot '..\target\debug\proxyline.exe')
)
$ErrorActionPreference = 'Stop'
$ProxylineExe = (Resolve-Path $ProxylineExe).Path
$script:failed = $false
function Test-Step([string]$name, [bool]$ok) {
    if ($ok) { "PASS  $name" } else { "FAIL  $name"; $script:failed = $true }
}

# 1) Firewall: inbound allow for proxyline.exe, redirect port only. LAN stays blocked by the guard handle + conntrack.
$fw = 'ProxyLine redirect'
if (-not (Get-NetFirewallRule -DisplayName $fw -ErrorAction SilentlyContinue)) {
    New-NetFirewallRule -DisplayName $fw -Direction Inbound -Action Allow -Program $ProxylineExe -Protocol TCP -LocalPort $RedirectPort | Out-Null
}
Get-NetFirewallRule -DisplayName $fw | Get-NetFirewallPortFilter | Format-Table Protocol, LocalPort -AutoSize

# 2) Same binary under a different name, so app rules can tell them apart.
$curl = (Get-Command curl.exe).Source
$proxied = Join-Path $env:TEMP 'curl-proxied.exe'
Copy-Item $curl $proxied -Force
function Get-Ip([string]$exe) { (& $exe -s --max-time 15 https://api.ipify.org) -join '' }

$real = Get-Ip $curl
"Real IP: $real"
if (-not $real) { throw 'could not determine the real IP (no internet?)' }

# Starts an elevated capture engine with [capture] + [[rules]] appended to the base config.
function Invoke-WithEngine([string]$captureToml, [scriptblock]$body) {
    $dir = Join-Path $env:TEMP ("proxyline-ac12-" + [guid]::NewGuid())
    New-Item -ItemType Directory $dir | Out-Null
    # Drop the saved [capture] table and `rules = []` (TOML forbids redefining them), then append ours.
    $skip = $false
    $base = foreach ($l in Get-Content $BaseConfig) {
        if ($l -match '^\[') { $skip = ($l -eq '[capture]') }
        if (-not $skip -and $l -notmatch '^rules = \[\]') { $l }
    }
    ($base -join "`n") + "`n" + $captureToml | Set-Content (Join-Path $dir 'config.toml') -Encoding utf8
    $p = Start-Process $ProxylineExe -ArgumentList "--config-dir `"$dir`" run --capture --redirect-port $RedirectPort" -PassThru -NoNewWindow
    try {
        Start-Sleep 3
        if ($p.HasExited) { throw "proxyline exited early (code $($p.ExitCode))" }
        & $body
    } finally {
        & $ProxylineExe --config-dir $dir stop 2>$null | Out-Null
        Start-Sleep 1
        if (-not $p.HasExited) { Stop-Process $p -Force }
        Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

# 3-4) Include mode: only curl-proxied.exe goes to the pool.
Invoke-WithEngine @"
[capture]
enabled = true
mode = "include"
block_quic = true

[[rules]]
match = { app = "curl-proxied.exe" }
target = { pool = "$Pool" }
"@ {
    $ip = Get-Ip $proxied
    Test-Step "include: curl-proxied ($ip) != real" ($ip -and $ip -ne $real)
    Test-Step 'include: plain curl == real' ((Get-Ip $curl) -eq $real)
}

# 5) Domain rule above the app rule wins.
Invoke-WithEngine @"
[capture]
enabled = true
mode = "include"

[[rules]]
match = { domain = "api.ipify.org" }
target = "direct"

[[rules]]
match = { app = "curl-proxied.exe" }
target = { pool = "$Pool" }
"@ {
    Test-Step 'domain Direct overrides app rule' ((Get-Ip $proxied) -eq $real)
}

# 6) Exclude mode: listed app goes Direct, everything else to the pool.
Invoke-WithEngine @"
[capture]
enabled = true
mode = "exclude"
default_target = { pool = "$Pool" }

[[rules]]
match = { app = "curl.exe" }
target = "direct"
"@ {
    $ip = Get-Ip $proxied
    Test-Step "exclude: curl-proxied ($ip) != real" ($ip -and $ip -ne $real)
    Test-Step 'exclude: listed curl == real' ((Get-Ip $curl) -eq $real)

    # 7) A connection the NAT did not reflect must be closed by the listener (conntrack miss).
    $lan = (Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.PrefixOrigin -ne 'WellKnown' -and $_.IPAddress -notlike '169.254*' } | Select-Object -First 1).IPAddress
    $refused = $true
    try {
        $c = [Net.Sockets.TcpClient]::new($lan, $RedirectPort)
        $s = $c.GetStream(); $s.ReadTimeout = 2000
        $refused = ($s.Read([byte[]]::new(1), 0, 1) -eq 0)
        $c.Close()
    } catch { $refused = $true }
    Test-Step "unreflected connect to ${lan}:$RedirectPort closed" $refused
    "MANUAL: from another LAN host run 'Test-NetConnection $lan -Port $RedirectPort' -> expect TcpTestSucceeded False (guard drops it)."
}

"MANUAL (optional): Chrome with an app rule for chrome.exe -> pool; https://api.ipify.org shows the pool IP, QUIC falls back to TCP."
if ($script:failed) { exit 1 }
