<#
.SYNOPSIS
Scans a locked Keyhaven desktop memory dump (or creates one via Sysinternals procdump)
to verify no plaintext master password or secret canary remains in process memory after lock.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$Canary,

    [string]$DumpPath,

    [string]$ProcessName = "Keyhaven",

    [string]$ProcdumpPath = "procdump64.exe"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if ($Canary.Length -lt 16) {
    throw "Use a unique test canary of at least 16 characters so binary scan results are unambiguous."
}

$tempDump = $null
try {
    if (-not $DumpPath) {
        $proc = Get-Process -Name $ProcessName -ErrorAction Stop | Select-Object -First 1
        $tempDump = Join-Path $env:TEMP ("keyhaven-lock-scan-{0}.dmp" -f $proc.Id)
        Write-Host "Capturing full memory dump of $($proc.ProcessName) (PID $($proc.Id)) to $tempDump..."
        & $ProcdumpPath -accepteula -ma $proc.Id $tempDump | Out-Null
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path $tempDump)) {
            throw "procdump failed with exit code $LASTEXITCODE"
        }
        $DumpPath = $tempDump
    }

    if (-not (Test-Path $DumpPath)) {
        throw "Dump file not found: $DumpPath"
    }

    $utf8Needle = [System.Text.Encoding]::UTF8.GetBytes($Canary)
    $utf16Needle = [System.Text.Encoding]::Unicode.GetBytes($Canary)

    $stream = [System.IO.File]::OpenRead($DumpPath)
    try {
        $chunkSize = 4 * 1024 * 1024
        $overlap = [Math]::Max($utf8Needle.Length, $utf16Needle.Length) - 1
        $buffer = New-Object byte[] ($chunkSize + $overlap)
        $carry = 0
        $offset = [int64]0

        while ($true) {
            $read = $stream.Read($buffer, $carry, $chunkSize)
            if ($read -eq 0) { break }
            $total = $carry + $read

            foreach ($pair in @(
                @{ Name = "UTF-8"; Needle = $utf8Needle },
                @{ Name = "UTF-16LE"; Needle = $utf16Needle }
            )) {
                $needle = $pair.Needle
                for ($i = 0; $i -le ($total - $needle.Length); $i++) {
                    $matched = $true
                    for ($j = 0; $j -lt $needle.Length; $j++) {
                        if ($buffer[$i + $j] -ne $needle[$j]) {
                            $matched = $false
                            break
                        }
                    }
                    if ($matched) {
                        Write-Error ("FAIL: found {0} canary in memory dump at offset 0x{1:X}" -f $pair.Name, ($offset + $i - $carry))
                        exit 1
                    }
                }
            }

            $carry = [Math]::Min($overlap, $total)
            if ($carry -gt 0) {
                [Array]::Copy($buffer, $total - $carry, $buffer, 0, $carry)
            }
            $offset += $read
        }
    }
    finally {
        $stream.Dispose()
    }

    Write-Host "PASS: 0 occurrences of test canary found in $DumpPath."
    exit 0
}
finally {
    if ($tempDump -and (Test-Path $tempDump)) {
        Remove-Item -Force $tempDump -ErrorAction SilentlyContinue
    }
}
