<#
.SYNOPSIS
    Installs or removes a test-signed FOSSPcap development build on a test VM.

.DESCRIPTION
    FOR TEST MACHINES ONLY. The script trusts the build's test certificate
    machine-wide and installs a kernel driver. Take a VM snapshot first.

    Requirements: an elevated PowerShell, Secure Boot off and test signing on
    (bcdedit /set testsigning on, then reboot).

    -PackageDir is the extracted "driver-<platform>-Release" artifact from the
    GitHub Actions build. It contains fosspcap.cer and a fosspcap\ folder with
    fosspcap.inf, fosspcap.sys and fosspcap.cat.

    A report of the machine state is written after every run; attach it when
    reporting results.

    SPDX-License-Identifier: BSD-3-Clause

.EXAMPLE
    .\install-dev.ps1 -PackageDir C:\temp\driver-x64-Release

.EXAMPLE
    .\install-dev.ps1 -Uninstall
#>
[CmdletBinding(DefaultParameterSetName = 'Install')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Install')]
    [string]$PackageDir,

    [Parameter(Mandatory, ParameterSetName = 'Uninstall')]
    [switch]$Uninstall,

    [string]$ReportPath = (Join-Path (Get-Location) 'fosspcap-vm-report.txt')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ComponentId = 'fosspcap_lwf'
$ServiceName = 'fosspcap'
$InfName = 'fosspcap.inf'

function Assert-Elevated {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run this script from an elevated PowerShell.'
    }
}

function Test-TestSigning {
    # Language-independent: the boot options the kernel was started with.
    $options = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control').SystemStartOptions
    return ($options -match 'TESTSIGNING')
}

function Invoke-Native {
    param([string]$File, [string[]]$Arguments)
    Write-Host "> $File $($Arguments -join ' ')"
    $output = & $File @Arguments 2>&1
    $output | ForEach-Object { Write-Host "  $_" }
    return $LASTEXITCODE
}

function Get-InstalledPackage {
    # The published name (oemNN.inf) of our driver package in the driver store.
    Get-WindowsDriver -Online |
        Where-Object { (Split-Path $_.OriginalFileName -Leaf) -ieq $InfName }
}

function Write-Report {
    $lines = [System.Collections.Generic.List[string]]::new()
    $os = Get-CimInstance Win32_OperatingSystem
    $lines.Add("FOSSPcap VM report  $(Get-Date -Format s)")
    $lines.Add("OS            : $($os.Caption) $($os.Version) $($os.OSArchitecture)")
    $lines.Add("Test signing  : $(Test-TestSigning)")

    try { $secureBoot = Confirm-SecureBootUEFI } catch { $secureBoot = "unknown ($($_.Exception.Message))" }
    $lines.Add("Secure Boot   : $secureBoot")

    try {
        $guard = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard
        # 2 = hypervisor-enforced code integrity (memory integrity)
        $lines.Add("HVCI running  : $($guard.SecurityServicesRunning -contains 2)")
    } catch {
        $lines.Add("HVCI running  : unknown ($($_.Exception.Message))")
    }

    $service = Get-CimInstance Win32_SystemDriver -Filter "Name='$ServiceName'"
    if ($service) {
        $lines.Add("Service       : $($service.State), start mode $($service.StartMode), $($service.PathName)")
    } else {
        $lines.Add('Service       : not installed')
    }

    $packages = @(Get-InstalledPackage)
    if ($packages.Count -gt 0) {
        foreach ($p in $packages) { $lines.Add("Driver store  : $($p.Driver) version $($p.Version) date $($p.Date)") }
    } else {
        $lines.Add('Driver store  : no FOSSPcap package')
    }

    $lines.Add('Bindings      :')
    $bindings = @(Get-NetAdapterBinding -ComponentID $ComponentId -ErrorAction SilentlyContinue)
    if ($bindings.Count -eq 0) { $lines.Add('  (none)') }
    foreach ($b in $bindings) { $lines.Add("  $($b.Name): enabled=$($b.Enabled)") }

    $lines.Add('Driver Verifier:')
    (& verifier.exe /querysettings 2>&1) | ForEach-Object { $lines.Add("  $_") }

    Set-Content -Path $ReportPath -Value $lines -Encoding UTF8
    Write-Host ''
    $lines | ForEach-Object { Write-Host $_ }
    Write-Host ''
    Write-Host "Report written to $ReportPath"
}

Assert-Elevated

if ($Uninstall) {
    $code = Invoke-Native 'netcfg.exe' @('-u', $ComponentId)
    if ($code -ne 0) { Write-Warning "netcfg -u returned $code (the filter may not have been installed)." }

    foreach ($package in @(Get-InstalledPackage)) {
        $code = Invoke-Native 'pnputil.exe' @('/delete-driver', $package.Driver, '/uninstall', '/force')
        if ($code -ne 0) { Write-Warning "pnputil returned $code for $($package.Driver)." }
    }

    Write-Report
    return
}

if (-not (Test-TestSigning)) {
    throw 'Test signing is not enabled. Run "bcdedit /set testsigning on" (Secure Boot must be off) and reboot.'
}

$inf = Get-ChildItem -Path $PackageDir -Recurse -Filter $InfName | Select-Object -First 1
if (-not $inf) { throw "$InfName not found under $PackageDir" }
foreach ($name in 'fosspcap.sys', 'fosspcap.cat') {
    if (-not (Test-Path (Join-Path $inf.DirectoryName $name))) { throw "$name not found next to $($inf.FullName)" }
}
$certificate = Get-ChildItem -Path $PackageDir -Recurse -Filter *.cer | Select-Object -First 1
if (-not $certificate) { throw "No test certificate (*.cer) found under $PackageDir" }

Write-Host "Trusting test certificate $($certificate.Name) for this machine"
foreach ($store in 'Cert:\LocalMachine\Root', 'Cert:\LocalMachine\TrustedPublisher') {
    [void](Import-Certificate -FilePath $certificate.FullName -CertStoreLocation $store)
}

# An NDIS filter must be installed through INetCfg; netcfg.exe is the in-box tool.
$code = Invoke-Native 'netcfg.exe' @('-l', $inf.FullName, '-c', 's', '-i', $ComponentId)
Write-Report
if ($code -ne 0) { throw "netcfg failed with exit code $code." }
