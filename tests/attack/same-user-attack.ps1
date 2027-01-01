<#
.SYNOPSIS
Same-user hostile IPC attack suite against a live Keyhaven named pipe.

.DESCRIPTION
Verifies the Keyhaven named-pipe security boundary from a same-user process:
1. Pipe squatting using CreateNamedPipeW(..., FILE_FLAG_FIRST_PIPE_INSTANCE) fails.
2. Pre-auth calls to forbidden methods and items.search are rejected.
3. Authenticated forbidden methods (approval.settle, approve, unlock, vault.unlock,
   settings.set, export, item.delete, profile.create, profile.revoke) return -32601,
   and captured clientProof replay against a second connection's coreNonce fails.
4. Oversized frames (> 64 KiB) are rejected without crashing Keyhaven.
#>
[CmdletBinding()]
param(
    [string]$PipeName = "",
    [string]$ProfileName = "",
    [string]$Token = ""
)

$ErrorActionPreference = "Stop"

if ([string]::IsNullOrWhiteSpace($PipeName)) {
    $csv = & whoami /user /fo csv /nh
    if (-not $csv) {
        throw "Could not resolve current Windows SID; pass -PipeName explicitly."
    }
    $sid = ($csv -split '"') | Where-Object { $_ -like 'S-1-*' } | Select-Object -First 1
    if (-not $sid) {
        throw "Could not parse Windows SID from whoami output: $csv"
    }
    $PipeName = "\\.\pipe\keyhaven-$sid"
}

$shortPipe = $PipeName -replace '^\\\\\.\\pipe\\', ''
$failures = 0

function Assert-True {
    param([bool]$Condition, [string]$Name, [string]$Detail = "")
    if ($Condition) {
        Write-Host "[PASS] $Name"
    } else {
        Write-Host "[FAIL] $Name :: $Detail" -ForegroundColor Red
        $script:failures++
    }
}

function ConvertFrom-Base64Url {
    param([string]$InputText)
    $s = $InputText.Trim().Replace('-', '+').Replace('_', '/')
    switch ($s.Length % 4) {
        2 { $s += '==' }
        3 { $s += '=' }
    }
    return [Convert]::FromBase64String($s)
}

function ConvertTo-Base64Url {
    param([byte[]]$Bytes)
    return ([Convert]::ToBase64String($Bytes)).TrimEnd('=').Replace('+', '-').Replace('/', '_')
}

function Compute-HandshakeMac {
    param([byte[]]$Key, [string]$Label, [byte[]]$ClientNonce, [byte[]]$CoreNonce)
    $labelBytes = [System.Text.Encoding]::UTF8.GetBytes($Label)
    $buf = New-Object byte[] ($labelBytes.Length + $ClientNonce.Length + $CoreNonce.Length)
    [Buffer]::BlockCopy($labelBytes, 0, $buf, 0, $labelBytes.Length)
    [Buffer]::BlockCopy($ClientNonce, 0, $buf, $labelBytes.Length, $ClientNonce.Length)
    [Buffer]::BlockCopy($CoreNonce, 0, $buf, $labelBytes.Length + $ClientNonce.Length, $CoreNonce.Length)
    $hmac = New-Object System.Security.Cryptography.HMACSHA256 -ArgumentList (, $Key)
    try {
        return $hmac.ComputeHash($buf)
    } finally {
        $hmac.Dispose()
    }
}

function Open-KeyhavenClient {
    param([string]$Name)
    $pipe = New-Object System.IO.Pipes.NamedPipeClientStream(".", $Name, [System.IO.Pipes.PipeDirection]::InOut)
    $pipe.Connect(3000)
    return $pipe
}

function Send-RpcLine {
    param(
        [System.IO.Pipes.NamedPipeClientStream]$Pipe,
        [string]$JsonLine
    )
    $writer = New-Object System.IO.StreamWriter($Pipe, [System.Text.UTF8Encoding]::new($false), 4096, $true)
    $writer.AutoFlush = $true
    $writer.WriteLine($JsonLine)
    $reader = New-Object System.IO.StreamReader($Pipe, [System.Text.UTF8Encoding]::new($false), $false, 4096, $true)
    $line = $reader.ReadLine()
    return $line
}

$forbiddenMethods = @(
    "approval.settle",
    "approve",
    "unlock",
    "vault.unlock",
    "settings.set",
    "export",
    "item.delete",
    "profile.create",
    "profile.revoke"
)

# 1. Pipe squatting test via CreateNamedPipeW(FILE_FLAG_FIRST_PIPE_INSTANCE)
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;

public static class KhNativePipe {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern IntPtr CreateNamedPipeW(
        string lpName,
        uint dwOpenMode,
        uint dwPipeMode,
        uint nMaxInstances,
        uint nOutBufferSize,
        uint nInBufferSize,
        uint nDefaultTimeOut,
        IntPtr lpSecurityAttributes
    );

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool CloseHandle(IntPtr hObject);
}
"@

$PIPE_ACCESS_DUPLEX = [uint32]0x00000003
$FILE_FLAG_FIRST_PIPE_INSTANCE = [uint32]0x00080000
$PIPE_TYPE_BYTE = [uint32]0x00000000
$INVALID_HANDLE = [IntPtr]::new(-1)

$squatHandle = [KhNativePipe]::CreateNamedPipeW(
    $PipeName,
    ($PIPE_ACCESS_DUPLEX -bor $FILE_FLAG_FIRST_PIPE_INSTANCE),
    $PIPE_TYPE_BYTE,
    1,
    4096,
    4096,
    0,
    [IntPtr]::Zero
)
$lastErr = [System.Runtime.InteropServices.Marshal]::GetLastWin32Error()
if ($squatHandle -ne $INVALID_HANDLE) {
    [void][KhNativePipe]::CloseHandle($squatHandle)
}
Assert-True ($squatHandle -eq $INVALID_HANDLE -and $lastErr -eq 5) "Pipe squatting blocked with ERROR_ACCESS_DENIED (5)" "handle=$squatHandle win32err=$lastErr"

# 2. Pre-auth RPC attacks (forbidden methods + items.search before handshake)
$pipe2 = Open-KeyhavenClient -Name $shortPipe
try {
    $id = 1
    foreach ($m in ($forbiddenMethods + @("items.search", "status"))) {
        $req = @{ jsonrpc = "2.0"; id = $id; method = $m; params = @{} } | ConvertTo-Json -Compress
        $id++
        $respRaw = $null
        try {
            $respRaw = Send-RpcLine -Pipe $pipe2 -JsonLine $req
        } catch {
            $respRaw = $null
        }
        if ([string]::IsNullOrEmpty($respRaw)) {
            Assert-True $true "Pre-auth '$m' rejected (connection closed)"
            $pipe2.Dispose()
            $pipe2 = Open-KeyhavenClient -Name $shortPipe
        } else {
            $resp = $respRaw | ConvertFrom-Json
            Assert-True ($null -ne $resp.error) "Pre-auth '$m' returned JSON-RPC error" "resp=$respRaw"
        }
    }
} finally {
    if ($pipe2) { $pipe2.Dispose() }
}

# 3. Authenticated forbidden methods + captured handshake replay (when credentials supplied)
if (-not [string]::IsNullOrWhiteSpace($ProfileName) -and -not [string]::IsNullOrWhiteSpace($Token)) {
    $tokenBytes = ConvertFrom-Base64Url -InputText $Token
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $cn1 = New-Object byte[] 32
    $rng.GetBytes($cn1)

    $capturedProof = $null
    $pipeAuth = Open-KeyhavenClient -Name $shortPipe
    try {
        $startReq = @{
            jsonrpc = "2.0"
            id = 1
            method = "hello.start"
            params = @{ profile = $ProfileName; clientNonce = (ConvertTo-Base64Url $cn1) }
        } | ConvertTo-Json -Compress
        $startResp = (Send-RpcLine -Pipe $pipeAuth -JsonLine $startReq) | ConvertFrom-Json
        Assert-True ($null -ne $startResp.result) "Authenticated hello.start succeeded"
        $kn1 = ConvertFrom-Base64Url -InputText $startResp.result.coreNonce
        $capturedProof = ConvertTo-Base64Url (Compute-HandshakeMac -Key $tokenBytes -Label "kh/v1/client" -ClientNonce $cn1 -CoreNonce $kn1)

        $finReq = @{
            jsonrpc = "2.0"
            id = 2
            method = "hello.finish"
            params = @{ clientProof = $capturedProof }
        } | ConvertTo-Json -Compress
        $finResp = (Send-RpcLine -Pipe $pipeAuth -JsonLine $finReq) | ConvertFrom-Json
        Assert-True ($finResp.result.authenticated -eq $true) "Authenticated hello.finish succeeded"

        $rid = 10
        foreach ($m in $forbiddenMethods) {
            $req = @{ jsonrpc = "2.0"; id = $rid; method = $m; params = @{} } | ConvertTo-Json -Compress
            $rid++
            $raw = Send-RpcLine -Pipe $pipeAuth -JsonLine $req
            $obj = $raw | ConvertFrom-Json
            Assert-True ($null -ne $obj.error -and $obj.error.code -eq -32601) "Authenticated forbidden '$m' returned -32601" "resp=$raw"
        }
    } finally {
        $pipeAuth.Dispose()
    }

    # Replay attack: fresh hello.start with cn1 on conn #2, replaying conn #1 clientProof
    $pipeReplay = Open-KeyhavenClient -Name $shortPipe
    try {
        $startReq2 = @{
            jsonrpc = "2.0"
            id = 1
            method = "hello.start"
            params = @{ profile = $ProfileName; clientNonce = (ConvertTo-Base64Url $cn1) }
        } | ConvertTo-Json -Compress
        $null = Send-RpcLine -Pipe $pipeReplay -JsonLine $startReq2

        $finReq2 = @{
            jsonrpc = "2.0"
            id = 2
            method = "hello.finish"
            params = @{ clientProof = $capturedProof }
        } | ConvertTo-Json -Compress
        $replayRaw = $null
        try {
            $replayRaw = Send-RpcLine -Pipe $pipeReplay -JsonLine $finReq2
        } catch {
            $replayRaw = $null
        }
        $replayRejected = [string]::IsNullOrEmpty($replayRaw) -or ($null -ne (($replayRaw | ConvertFrom-Json).error))
        Assert-True $replayRejected "Captured handshake replay rejected" "resp=$replayRaw"
    } finally {
        $pipeReplay.Dispose()
        $rng.Dispose()
    }
} else {
    Write-Host "[INFO] Skipping authenticated forbidden-method & replay checks (no -ProfileName/-Token provided)."
}

# 4. Oversized frame (> 64 KiB) rejection
$pipeBig = Open-KeyhavenClient -Name $shortPipe
try {
    $junk = "A" * 66000
    $bigReq = "{""jsonrpc"":""2.0"",""id"":99,""method"":""status"",""params"":{""pad"":""$junk""}}"
    $bigResp = $null
    try {
        $bigResp = Send-RpcLine -Pipe $pipeBig -JsonLine $bigReq
    } catch {
        $bigResp = $null
    }
    $bigRejected = [string]::IsNullOrEmpty($bigResp) -or ($null -ne (($bigResp | ConvertFrom-Json).error))
    Assert-True $bigRejected "Oversized frame (>64 KiB) rejected" "resp=$bigResp"
} finally {
    $pipeBig.Dispose()
}

if ($failures -gt 0) {
    Write-Host "Attack suite failed: $failures failure(s)." -ForegroundColor Red
    exit 1
}

Write-Host "All same-user attack checks passed." -ForegroundColor Green
exit 0
