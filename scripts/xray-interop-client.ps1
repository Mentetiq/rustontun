# Interop test: RustonTun client (rtun) -> real Xray-core server.
# Usage: powershell -ExecutionPolicy Bypass -File scripts\xray-interop-client.ps1
param(
    [string]$Xray = "D:\opencode projects\Tutun\xray\xray.exe",
    [string]$Rtun = (Join-Path $PSScriptRoot "..\target\debug\rtun.exe"),
    [switch]$Keep
)
$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$OutputEncoding = [Text.Encoding]::UTF8
$UUID = "11111111-2222-3333-4444-555555555555"
$work = Join-Path $env:TEMP ("rustontun-xray-client-" + [guid]::NewGuid().ToString("N"))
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
function TlsSettings([string]$cert, [string]$key) {
    return [ordered]@{
        certificates = @([ordered]@{ certificateFile = $cert; keyFile = $key })
    }
}

try {
    if (-not (Test-Path $Xray)) { throw "xray.exe не найден: $Xray" }
    if (-not (Test-Path $Rtun)) { throw "rtun.exe не найден: $Rtun (соберите: cargo build --bins)" }

    Push-Location $work
    & $Xray tls cert -domain=localhost -file=cert | Out-Null
    Pop-Location
    $cert = Join-Path $work "cert.crt"
    $key = Join-Path $work "cert.key"

    $xout = (& $Xray x25519) -join "`n"
    $priv = ([regex]::Match($xout, '(?:PrivateKey|Private key):\s*(\S+)')).Groups[1].Value
    $pub = ([regex]::Match($xout, '(?:Password \(PublicKey\)|PublicKey|Public key):\s*(\S+)')).Groups[1].Value
    if (-not $priv -or -not $pub) { throw "не удалось разобрать вывод xray x25519: $xout" }

    $ports = @{
        vless_tcp    = Get-FreePort
        vless_ws     = Get-FreePort
        vless_tls    = Get-FreePort
        vless_ws_tls = Get-FreePort
        trojan_tls   = Get-FreePort
        ss_legacy    = Get-FreePort
        ss_2022      = Get-FreePort
        reality      = Get-FreePort
        reality_vis  = Get-FreePort
    }
    $ssKeyB64 = [Convert]::ToBase64String([byte[]](1..16 | ForEach-Object { 7 }))

    $inbounds = @(
        [ordered]@{
            listen = "127.0.0.1"; port = $ports.vless_tcp; protocol = "vless"
            settings = [ordered]@{ clients = @([ordered]@{ id = $UUID }); decryption = "none" }
            streamSettings = [ordered]@{ network = "tcp"; security = "none" }
        },
        [ordered]@{
            listen = "127.0.0.1"; port = $ports.vless_ws; protocol = "vless"
            settings = [ordered]@{ clients = @([ordered]@{ id = $UUID }); decryption = "none" }
            streamSettings = [ordered]@{ network = "ws"; security = "none"; wsSettings = [ordered]@{ path = "/ws" } }
        },
        [ordered]@{
            listen = "127.0.0.1"; port = $ports.vless_tls; protocol = "vless"
            settings = [ordered]@{ clients = @([ordered]@{ id = $UUID }); decryption = "none" }
            streamSettings = [ordered]@{ network = "tcp"; security = "tls"; tlsSettings = (TlsSettings $cert $key) }
        },
        [ordered]@{
            listen = "127.0.0.1"; port = $ports.vless_ws_tls; protocol = "vless"
            settings = [ordered]@{ clients = @([ordered]@{ id = $UUID }); decryption = "none" }
            streamSettings = [ordered]@{
                network = "ws"; security = "tls"; wsSettings = [ordered]@{ path = "/ws" }
                tlsSettings = (TlsSettings $cert $key)
            }
        },
        [ordered]@{
            listen = "127.0.0.1"; port = $ports.trojan_tls; protocol = "trojan"
            settings = [ordered]@{ clients = @([ordered]@{ password = "trojan-password" }) }
            streamSettings = [ordered]@{ network = "tcp"; security = "tls"; tlsSettings = (TlsSettings $cert $key) }
        },
        [ordered]@{
            listen = "127.0.0.1"; port = $ports.ss_legacy; protocol = "shadowsocks"
            settings = [ordered]@{ method = "aes-256-gcm"; password = "legacy-password"; network = "tcp" }
        },
        [ordered]@{
            listen = "127.0.0.1"; port = $ports.ss_2022; protocol = "shadowsocks"
            settings = [ordered]@{ method = "2022-blake3-aes-128-gcm"; password = $ssKeyB64; network = "tcp" }
        },
        [ordered]@{
            listen = "127.0.0.1"; port = $ports.reality; protocol = "vless"
            settings = [ordered]@{ clients = @([ordered]@{ id = $UUID; flow = "" }); decryption = "none" }
            streamSettings = [ordered]@{
                network = "tcp"; security = "reality"
                realitySettings = [ordered]@{
                    show = $false
                    target = "www.microsoft.com:443"
                    xver = 0
                    serverNames = @("www.microsoft.com")
                    privateKey = $priv
                    shortIds = @("0123456789abcdef")
                    maxTimeDiff = 60000
                }
            }
        },
        [ordered]@{
            listen = "127.0.0.1"; port = $ports.reality_vis; protocol = "vless"
            settings = [ordered]@{ clients = @([ordered]@{ id = $UUID; flow = "xtls-rprx-vision" }); decryption = "none" }
            streamSettings = [ordered]@{
                network = "tcp"; security = "reality"
                realitySettings = [ordered]@{
                    show = $false
                    target = "www.microsoft.com:443"
                    xver = 0
                    serverNames = @("www.microsoft.com")
                    privateKey = $priv
                    shortIds = @("0123456789abcdef")
                    maxTimeDiff = 60000
                }
            }
        }
    )
    $serverCfg = [ordered]@{
        log = [ordered]@{ loglevel = "warning" }
        inbounds = $inbounds
        outbounds = @([ordered]@{ protocol = "freedom"; settings = @{} })
    }
    $serverCfgPath = Join-Path $work "xray-server.json"
    Write-Utf8NoBom $serverCfgPath ($serverCfg | ConvertTo-Json -Depth 20)

    $xlog = Join-Path $work "xray.log"
    $xerr = Join-Path $work "xray.err.log"
    $xp = Start-Process -FilePath $Xray -ArgumentList @("run", "-c", $serverCfgPath) -PassThru -WindowStyle Hidden -RedirectStandardOutput $xlog -RedirectStandardError $xerr
    $procs += $xp
    foreach ($kv in $ports.GetEnumerator()) {
        if (-not (Wait-Port $kv.Value 10)) { throw "Xray не открыл порт $($kv.Key) ($($kv.Value))" }
    }

    $b64 = { param($s) [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($s)) }
    $links = [ordered]@{
        "vless-tcp"    = "vless://$UUID@127.0.0.1:$($ports.vless_tcp)?encryption=none&security=none&type=tcp#xray-vless-tcp"
        "vless-ws"     = "vless://$UUID@127.0.0.1:$($ports.vless_ws)?encryption=none&security=none&type=ws&path=%2Fws#xray-vless-ws"
        "vless-tls"    = "vless://$UUID@127.0.0.1:$($ports.vless_tls)?encryption=none&security=tls&sni=localhost&allowInsecure=1&type=tcp#xray-vless-tls"
        "vless-ws-tls" = "vless://$UUID@127.0.0.1:$($ports.vless_ws_tls)?encryption=none&security=tls&sni=localhost&allowInsecure=1&type=ws&path=%2Fws&host=localhost#xray-vless-ws-tls"
        "trojan-tls"   = "trojan://trojan-password@127.0.0.1:$($ports.trojan_tls)?security=tls&sni=localhost&allowInsecure=1&type=tcp#xray-trojan-tls"
        "ss-legacy"    = "ss://$(& $b64 'aes-256-gcm:legacy-password')@127.0.0.1:$($ports.ss_legacy)#xray-ss-legacy"
        "ss-2022"      = "ss://$(& $b64 "2022-blake3-aes-128-gcm:$ssKeyB64")@127.0.0.1:$($ports.ss_2022)#xray-ss-2022"
        "reality"      = "vless://$UUID@127.0.0.1:$($ports.reality)?encryption=none&security=reality&sni=www.microsoft.com&fp=chrome&pbk=$pub&sid=0123456789abcdef&type=tcp#xray-reality"
        "reality-vis"  = "vless://$UUID@127.0.0.1:$($ports.reality_vis)?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=chrome&pbk=$pub&sid=0123456789abcdef&type=tcp#xray-reality-vision"
    }

    $failed = 0
    foreach ($item in $links.GetEnumerator()) {
        $name = $item.Key; $link = $item.Value
        $cfgPath = Join-Path $work "client-$name.toml"
        $proxyPort = Get-FreePort
        $toml = @"
api = "off"
listen = "127.0.0.1:$proxyPort"
mode = "global"
timeout_secs = 12
user_agent = "RustonTun/0.1"
links = ["$link"]
"@
        Write-Utf8NoBom $cfgPath $toml
        $oldEap = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        try {
            $out = (& $Rtun check --config $cfgPath 2>&1 | Out-String)
            $code = $LASTEXITCODE
        } finally { $ErrorActionPreference = $oldEap }
        if ($code -eq 0 -and $out -match "Внешний IP") {
            $ip = ([regex]::Match($out, "Внешний IP:\s*(\S+)")).Groups[1].Value
            Write-Host ("OK   {0,-12} внешний IP через Xray: {1}" -f $name, $ip) -ForegroundColor Green
        } else {
            $failed++
            Write-Host ("FAIL {0,-12} код {1}: {2}" -f $name, $code, ($out.Trim() -replace "`r?`n", " | ")) -ForegroundColor Red
        }
    }
    if ($failed -gt 0) { Write-Host "Провалено: $failed" -ForegroundColor Red; exit 1 }
    Write-Host "Все проверки client -> Xray пройдены." -ForegroundColor Green
}
finally {
    foreach ($p in $procs) {
        if ($p -and -not $p.HasExited) { try { $p.Kill() } catch {} }
    }
    if (-not $Keep) { Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue }
    else { Write-Host "Рабочая папка сохранена: $work" }
}
