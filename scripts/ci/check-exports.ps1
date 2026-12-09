<#
.SYNOPSIS
    Fails if a DLL does not export every function named in a list file.

.DESCRIPTION
    The list file has one function name per line; blank lines and lines that
    start with '#' are ignored. Used in CI to make sure wpcap.dll keeps the
    interface that existing applications import.

    SPDX-License-Identifier: BSD-3-Clause
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Dll,
    [Parameter(Mandatory)][string]$List
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$dumpbin = & $vswhere -latest -products * -find 'VC\Tools\MSVC\**\bin\Hostx64\x64\dumpbin.exe' |
    Select-Object -First 1
if (-not $dumpbin) { throw 'dumpbin.exe not found' }

$output = & $dumpbin /nologo /exports $Dll
if ($LASTEXITCODE -ne 0) { throw "dumpbin failed for $Dll" }

# Export table rows look like: "  ordinal hint RVA name [= decorated]".
$exports = [System.Collections.Generic.HashSet[string]]::new()
foreach ($line in $output) {
    if ($line -match '^\s+\d+\s+[0-9A-Fa-f]+\s+[0-9A-Fa-f]{8}\s+(\S+)') {
        [void]$exports.Add($Matches[1])
    }
}
if ($exports.Count -eq 0) { throw "No exports found in $Dll" }

$required = @(Get-Content $List |
    ForEach-Object { $_.Trim() } |
    Where-Object { $_ -and -not $_.StartsWith('#') })

$missing = @($required | Where-Object { -not $exports.Contains($_) })

Write-Host ('{0}: {1} exports, {2} required, {3} missing' -f (Split-Path $Dll -Leaf), $exports.Count, $required.Count, $missing.Count)
if ($missing.Count -gt 0) {
    $missing | ForEach-Object { Write-Host "missing: $_" }
    exit 1
}
