# Interop test: real Xray-core client -> RustonTun server (rtund).
# Usage: powershell -ExecutionPolicy Bypass -File scripts\xray-interop-server.ps1
param(
    [string]$Xray = "D:\opencode projects\Tutun\xray\xray.exe",
    [string]$Rtund = (Join-Path $PSScriptRoot "..\target\debug\rtund.exe"),
    [switch]$Keep
)
$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$OutputEncoding = [Text.Encoding]::UTF8
$UUID = "11111111-2222-3333-4444-555555555555"
$work = Join-Path $env:TEMP ("rustontun-xray-server-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $work | Out-Null
$procs = @()

function Get-FreePort {
    $l = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
    $l.Start(); $p = $l.LocalEndpoint.Port; $l.Stop(); return $p
}
function Wait-Port([int]$Port, [int]$TimeoutSec = 10) {
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ((Get-Date) -lt $deadline) {
        try {
            $c = [System.Net.Sockets.TcpClient]::new()
            $c.Connect("127.0.0.1", $Port); $c.Close(); return $true
        } catch { Start-Sleep -Milliseconds 100 }
    }
    return $false
}
function Write-Utf8NoBom([string]$Path, [string]$Text) {
    [System.IO.File]::WriteAllText($Path, $Text, [System.Text.UTF8Encoding]::new($false))
}
$script:certPin = ""
function TlsClientSettings {
    # Xray 26.x removed allowInsecure in favour of certificate pinning.
    return [ordered]@{ serverName = "localhost"; pinnedPeerCertSha256 = $script:certPin }
}

try {
    if (-not (Test-Path $Xray)) { throw "xray.exe не найден: $Xray" }
    if (-not (Test-Path $Rtund)) { throw "rtund.exe не найден: $Rtund (соберите: cargo build --bins)" }

    Push-Location $work
    & $Xray tls cert -domain=localhost -file=cert | Out-Null
    Pop-Location
    $cert = (Join-Path $work "cert.crt").Replace('\', '/')
    $key = (Join-Path $work "cert.key").Replace('\', '/')
    $pem = Get-Content (Join-Path $work "cert.crt") -Raw
    $der = [Convert]::FromBase64String(($pem -replace '-----BEGIN CERTIFICATE-----', '' -replace '-----END CERTIFICATE-----', '' -replace '\s', ''))
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $script:certPin = ([BitConverter]::ToString($sha.ComputeHash($der)) -replace '-', '').ToLowerInvariant()
    $ssKeyB64 = [Convert]::ToBase64String([byte[]](1..16 | ForEach-Object { 7 }))

    $ports = @{
        vless_tls    = Get-FreePort
        vless_ws_tls = Get-FreePort
        trojan_tls   = Get-FreePort
        ss_legacy    = Get-FreePort
        ss_2022      = Get-FreePort
    }

    $rtundCfg = @"
[[inbounds]]
name = "vless-tls"
listen = "127.0.0.1:$($ports.vless_tls)"
protocol = "vless"
users = ["$UUID"]
tls_cert = '$cert'
tls_key = '$key'

[[inbounds]]
name = "vless-ws-tls"
listen = "127.0.0.1:$($ports.vless_ws_tls)"
protocol = "vless"
transport = "ws"
ws_path = "/ws"
users = ["$UUID"]
tls_cert = '$cert'
tls_key = '$key'

[[inbounds]]
name = "trojan-tls"
listen = "127.0.0.1:$($ports.trojan_tls)"
protocol = "trojan"
users = ["trojan-password"]
tls_cert = '$cert'
tls_key = '$key'

[[inbounds]]
name = "ss-legacy"
listen = "127.0.0.1:$($ports.ss_legacy)"
protocol = "shadowsocks"
method = "aes-256-gcm"
users = ["legacy-password"]

[[inbounds]]
name = "ss-2022"
listen = "127.0.0.1:$($ports.ss_2022)"
protocol = "shadowsocks"
method = "2022-blake3-aes-128-gcm"
users = ["$ssKeyB64"]
"@
    $rtundCfgPath = Join-Path $work "rtund.toml"
    Write-Utf8NoBom $rtundCfgPath $rtundCfg

    $slog = Join-Path $work "rtund.log"
    $serr = Join-Path $work "rtund.err.log"
    $sp = Start-Process -FilePath $Rtund -ArgumentList @("run", "--config", $rtundCfgPath) -PassThru -WindowStyle Hidden -RedirectStandardOutput $slog -RedirectStandardError $serr
    $procs += $sp
    foreach ($kv in $ports.GetEnumerator()) {
        if (-not (Wait-Port $kv.Value 10)) { throw "rtund не открыл порт $($kv.Key) ($($kv.Value))" }
    }

    $outbounds = [ordered]@{
        "vless-tls" = [ordered]@{
            protocol = "vless"
            settings = [ordered]@{ vnext = @([ordered]@{ address = "127.0.0.1"; port = $ports.vless_tls; users = @([ordered]@{ id = $UUID; encryption = "none" }) }) }
            streamSettings = [ordered]@{ network = "tcp"; security = "tls"; tlsSettings = (TlsClientSettings) }
        }
        "vless-ws-tls" = [ordered]@{
            protocol = "vless"
            settings = [ordered]@{ vnext = @([ordered]@{ address = "127.0.0.1"; port = $ports.vless_ws_tls; users = @([ordered]@{ id = $UUID; encryption = "none" }) }) }
            streamSettings = [ordered]@{
                network = "ws"; security = "tls"; wsSettings = [ordered]@{ path = "/ws"; headers = [ordered]@{ Host = "localhost" } }
                tlsSettings = (TlsClientSettings)
            }
        }
        "trojan-tls" = [ordered]@{
            protocol = "trojan"
            settings = [ordered]@{ servers = @([ordered]@{ address = "127.0.0.1"; port = $ports.trojan_tls; password = "trojan-password" }) }
            streamSettings = [ordered]@{ network = "tcp"; security = "tls"; tlsSettings = (TlsClientSettings) }
        }
        "ss-legacy" = [ordered]@{
            protocol = "shadowsocks"
            settings = [ordered]@{ servers = @([ordered]@{ address = "127.0.0.1"; port = $ports.ss_legacy; method = "aes-256-gcm"; password = "legacy-password" }) }
        }
        "ss-2022" = [ordered]@{
            protocol = "shadowsocks"
            settings = [ordered]@{ servers = @([ordered]@{ address = "127.0.0.1"; port = $ports.ss_2022; method = "2022-blake3-aes-128-gcm"; password = $ssKeyB64 }) }
        }
    }

    $failed = 0
    foreach ($item in $outbounds.GetEnumerator()) {
        $name = $item.Key
        $socksPort = Get-FreePort
        $cfg = [ordered]@{
            log = [ordered]@{ loglevel = "warning" }
            inbounds = @([ordered]@{
                listen = "127.0.0.1"; port = $socksPort; protocol = "socks"
                settings = [ordered]@{ udp = $false; auth = "noauth" }
            })
            outbounds = @($item.Value)
        }
        $cfgPath = Join-Path $work "xray-client-$name.json"
        Write-Utf8NoBom $cfgPath ($cfg | ConvertTo-Json -Depth 20)
        $xlog = Join-Path $work "xray-client-$name.log"
        $xerr = Join-Path $work "xray-client-$name.err.log"
        $xp = Start-Process -FilePath $Xray -ArgumentList @("run", "-c", $cfgPath) -PassThru -WindowStyle Hidden -RedirectStandardOutput $xlog -RedirectStandardError $xerr
        $procs += $xp
        if (-not (Wait-Port $socksPort 8)) {
            $failed++
            Write-Host ("FAIL {0,-12} Xray-клиент не открыл SOCKS-порт" -f $name) -ForegroundColor Red
            continue
        }
        $body = ""
        try {
            $body = (& curl.exe -s --max-time 15 --socks5-hostname "127.0.0.1:$socksPort" "http://api.ipify.org") -join ""
            $code = $LASTEXITCODE
        } catch { $code = 1 }
        if ($code -eq 0 -and $body -match '^\s*\d{1,3}(\.\d{1,3}){3}\s*$') {
            Write-Host ("OK   {0,-12} Xray-клиент через rtund получил IP: {1}" -f $name, $body.Trim()) -ForegroundColor Green
        } else {
            $failed++
            Write-Host ("FAIL {0,-12} код {1}, ответ: {2}" -f $name, $code, ($body -replace "`r?`n", " ")) -ForegroundColor Red
        }
        if ($xp -and -not $xp.HasExited) { try { $xp.Kill() } catch {} }
    }
    if ($failed -gt 0) { Write-Host "Провалено: $failed" -ForegroundColor Red; exit 1 }
    Write-Host "Все проверки Xray -> rtund пройдены." -ForegroundColor Green
}
finally {
    foreach ($p in $procs) {
        if ($p -and -not $p.HasExited) { try { $p.Kill() } catch {} }
    }
    if (-not $Keep) { Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue }
    else { Write-Host "Рабочая папка сохранена: $work" }
}
