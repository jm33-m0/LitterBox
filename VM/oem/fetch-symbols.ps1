#Requires -Version 5.1
<#
    Pre-populate the local symbol cache from Microsoft's public symbol server.

    dbghelp's symsrv on this guest cannot resolve the server host over WinHTTP
    (WinHttpSendRequest: 0x800C2EE7 - ERROR_WINHTTP_NAME_NOT_RESOLVED) even
    though curl and WinHTTP COM reach it, so cdb/kd/x64dbg never download
    symbols themselves. This script parses each PE's CodeView RSDS record,
    builds the same
        <server>/<pdb>/<GUID><age>/<pdb>
    URL the symbol server expects, and fetches it with curl into the cache
    where dbghelp looks first. After that symsrv resolves those modules from
    disk and cdb shows "private pdb symbols" instead of bare addresses.

    Run it again for more modules:
        C:\Tools\fetch-symbols.ps1 -Modules user32.dll,ws2_32.dll
#>
[CmdletBinding()]
param(
    [string[]]$Modules = @(
        'ntdll.dll', 'kernel32.dll', 'kernelbase.dll', 'user32.dll',
        'advapi32.dll', 'ole32.dll', 'oleaut32.dll', 'shell32.dll',
        'shlwapi.dll', 'ws2_32.dll', 'wininet.dll', 'winhttp.dll',
        'crypt32.dll', 'bcrypt.dll', 'rpcrt4.dll', 'combase.dll',
        'gdi32.dll', 'ucrtbase.dll', 'sechost.dll', 'msvcrt.dll',
        'ntoskrnl.exe', 'hal.dll'
    ),
    [string]$SymbolCache = 'C:\symbols',
    [string]$Server = 'https://msdl.microsoft.com/download/symbols',
    [string]$LogPath
)

$ErrorActionPreference = 'Stop'

function Write-Log {
    param([string]$Message)
    Write-Host $Message
    if ($LogPath) {
        Add-Content -LiteralPath $LogPath -Value $Message -Encoding UTF8
    }
}

function Get-DebugRecord {
    param([string]$Path)

    $bytes = [System.IO.File]::ReadAllBytes($Path)
    if ($bytes.Length -lt 0x40) { throw 'file too small to be a PE' }
    $peOffset = [BitConverter]::ToInt32($bytes, 0x3C)
    if ([BitConverter]::ToUInt32($bytes, $peOffset) -ne 0x00004550) { throw 'missing PE signature' }

    $coff = $peOffset + 4
    $sectionCount = [BitConverter]::ToUInt16($bytes, $coff + 2)
    $optionalSize = [BitConverter]::ToUInt16($bytes, $coff + 16)
    $optional = $coff + 20
    $magic = [BitConverter]::ToUInt16($bytes, $optional)
    $dataDirs = $optional + $(if ($magic -eq 0x20B) { 112 } else { 96 })
    $debugRva = [BitConverter]::ToUInt32($bytes, $dataDirs + 48)
    $debugSize = [BitConverter]::ToUInt32($bytes, $dataDirs + 52)
    if ($debugRva -eq 0 -or $debugSize -eq 0) { throw 'no debug directory' }

    $sectionTable = $optional + $optionalSize
    $debugOffset = -1
    for ($i = 0; $i -lt $sectionCount; $i++) {
        $section = $sectionTable + ($i * 40)
        $virtualSize = [BitConverter]::ToUInt32($bytes, $section + 8)
        $virtualAddress = [BitConverter]::ToUInt32($bytes, $section + 12)
        $rawSize = [BitConverter]::ToUInt32($bytes, $section + 16)
        $rawPointer = [BitConverter]::ToUInt32($bytes, $section + 20)
        $span = [Math]::Max($virtualSize, $rawSize)
        if ($debugRva -ge $virtualAddress -and $debugRva -lt ($virtualAddress + $span)) {
            $debugOffset = $rawPointer + ($debugRva - $virtualAddress)
            break
        }
    }
    if ($debugOffset -lt 0) { throw 'debug directory is not mapped by any section' }

    for ($entry = $debugOffset; $entry -lt ($debugOffset + $debugSize); $entry += 28) {
        $type = [BitConverter]::ToUInt32($bytes, $entry + 12)
        $rawPointer = [BitConverter]::ToUInt32($bytes, $entry + 24)
        if ($type -ne 2 -or $rawPointer -eq 0) { continue }
        if ([Text.Encoding]::ASCII.GetString($bytes, $rawPointer, 4) -ne 'RSDS') { continue }

        $guidBytes = New-Object byte[] 16
        [Array]::Copy($bytes, $rawPointer + 4, $guidBytes, 0, 16)
        $age = [BitConverter]::ToUInt32($bytes, $rawPointer + 20)
        $nameStart = $rawPointer + 24
        $nameEnd = $nameStart
        while ($nameEnd -lt $bytes.Length -and $bytes[$nameEnd] -ne 0) { $nameEnd++ }
        $pdbName = [Text.Encoding]::ASCII.GetString($bytes, $nameStart, $nameEnd - $nameStart)
        $guid = (New-Object -TypeName System.Guid -ArgumentList (,$guidBytes)).ToString('N').ToUpperInvariant()

        return [pscustomobject]@{
            Pdb = Split-Path $pdbName -Leaf
            Key = $guid + ('{0:X}' -f $age)
        }
    }
    throw 'no CodeView RSDS record found'
}

function Resolve-ModulePath {
    param([string]$Name)

    if (Test-Path -LiteralPath $Name) { return (Resolve-Path -LiteralPath $Name).Path }
    foreach ($dir in @("$env:SystemRoot\System32", "$env:SystemRoot\SysWOW64")) {
        $candidate = Join-Path $dir $Name
        if (Test-Path -LiteralPath $candidate) { return $candidate }
    }
    throw "module not found: $Name"
}

$downloaded = 0
$cached = 0
$failed = 0

foreach ($module in $Modules) {
    try {
        $path = Resolve-ModulePath $module
        $record = Get-DebugRecord $path
        $destDir = Join-Path $SymbolCache (Join-Path $record.Pdb $record.Key)
        $dest = Join-Path $destDir $record.Pdb

        if ((Test-Path -LiteralPath $dest) -and (Get-Item -LiteralPath $dest).Length -gt 0) {
            Write-Log "cached   $module -> $dest"
            $cached++
            continue
        }

        New-Item -ItemType Directory -Path $destDir -Force | Out-Null
        $url = "$Server/$($record.Pdb)/$($record.Key)/$($record.Pdb)"
        & curl.exe -fsSL -m 300 -o $dest $url
        if ($LASTEXITCODE -ne 0) {
            Remove-Item -LiteralPath $dest -Force -ErrorAction SilentlyContinue
            throw "curl exited $LASTEXITCODE"
        }
        if (-not (Test-Path -LiteralPath $dest)) { throw 'download produced no file' }

        $bytes = [System.IO.File]::ReadAllBytes($dest)
        if ($bytes.Length -lt 4) {
            Remove-Item -LiteralPath $dest -Force -ErrorAction SilentlyContinue
            throw "downloaded file too small ($($bytes.Length) bytes)"
        }
        $magic = [Text.Encoding]::ASCII.GetString($bytes[0..3])
        if ($magic -eq 'MSCF') {
            # Symbol server returned the CAB (.pd_) form; expand it in place.
            $cab = "$dest.cab"
            Move-Item -LiteralPath $dest -Destination $cab -Force
            & expand.exe -F:$($record.Pdb) $cab $destDir | Out-Null
            Remove-Item -LiteralPath $cab -Force
            if (-not (Test-Path -LiteralPath $dest)) { throw 'CAB extraction produced no PDB' }
        }
        Write-Log "fetch    $module -> $dest"
        $downloaded++
    }
    catch {
        Write-Log "FAILED   $module : $($_.Exception.Message)"
        $failed++
    }
}

Write-Log "symbols: $downloaded fetched, $cached already cached, $failed failed"
if ($failed -gt 0) { exit 1 }
