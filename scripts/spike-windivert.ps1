#requires -RunAsAdministrator
<#
 USER-OPTIONAL elevated spike (the build loop does NOT wait for it).
 Runs the real Windows capture backend (example `windivert_spike`): outbound TCP from curl.exe is reflected
 into the local transparent listener, which answers "OK". curl targets 203.0.113.1 (TEST-NET-3, unroutable),
 so "OK" can only come from the reflect path.
 The WinDivert driver is embedded in the exe and written next to it on start.
 Success = prints "SPIKE PASS". Anything else = report "BLOCKED (WinDivert spike failed)".
#>
param([int]$RedirectPort = 18080)
$ErrorActionPreference = 'Stop'
$root = Join-Path $PSScriptRoot '..'
cargo build --manifest-path (Join-Path $root 'Cargo.toml') -p proxyline-capture --example windivert_spike
if ($LASTEXITCODE -ne 0) { throw 'cargo build of windivert_spike failed' }
$exe = Join-Path $root 'target\debug\examples\windivert_spike.exe'
$p = $null
try {
    $p = Start-Process $exe -ArgumentList "--redirect-port $RedirectPort" -PassThru -NoNewWindow
    Start-Sleep 2
    if ($p.HasExited) { throw "spike exited early (code $($p.ExitCode))" }
    $out = & curl.exe -s --max-time 5 http://203.0.113.1/
    if ($out -eq 'OK') { 'SPIKE PASS' } else { throw "SPIKE FAIL: got '$out'" }
} finally {
    if ($p -and -not $p.HasExited) { Stop-Process $p -Force }
}
