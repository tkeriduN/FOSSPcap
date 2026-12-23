<#
.SYNOPSIS
    Installs or removes a test-signed FOSSPcap development build on a test VM.

.DESCRIPTION
    FOR TEST MACHINES ONLY. The script trusts the build's test certificate
    machine-wide and installs a kernel driver. Take a VM snapshot first.

    Requirements: an elevated PowerShell, Secure Boot off and test signing on
    (bcdedit /set testsigning on, then reboot).

    -PackageDir is the extracted "vm-package-x64" or "driver-<platform>-Release"
    artifact from the GitHub Actions build. It contains fosspcap.cer and a
    fosspcap\ folder with fosspcap.inf, fosspcap.sys and fosspcap.cat.

    -WiresharkDir also copies wpcap.dll and Packet.dll into Wireshark's program
    folder, which is where Wireshark looks first. It needs "vm-package-x64".
    Give it together with -Uninstall to remove them again.

    A report of the machine state is written after every run; attach it when
    reporting results.

    SPDX-License-Identifier: BSD-3-Clause

.EXAMPLE
    .\install-dev.ps1 -PackageDir C:\temp\vm-package-x64 -WiresharkDir 'C:\Program Files\Wireshark'

.EXAMPLE
    .\install-dev.ps1 -Uninstall
#>
[CmdletBinding(DefaultParameterSetName = 'Install')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Install')]
    [string]$PackageDir,

    [Parameter(Mandatory, ParameterSetName = 'Uninstall')]
    [switch]$Uninstall,

    [string]$WiresharkDir,

    [string]$ReportPath = (Join-Path (Get-Location) 'fosspcap-vm-report.txt')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ComponentId = 'fosspcap_lwf'
$ServiceName = 'fosspcap'
$InfName = 'fosspcap.inf'
$CertificateStores = 'Cert:\LocalMachine\Root', 'Cert:\LocalMachine\TrustedPublisher'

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
    # Windows PowerShell turns a line on stderr into an exception under 'Stop'.
    $ErrorActionPreference = 'Continue'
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
    $ErrorActionPreference = 'Continue'
    (& verifier.exe /querysettings 2>&1) | ForEach-Object { $lines.Add("  $_") }

    Set-Content -Path $ReportPath -Value $lines -Encoding UTF8
    Write-Host ''
    $lines | ForEach-Object { Write-Host $_ }
    Write-Host ''
    Write-Host "Report written to $ReportPath"
}

# Lists the hashes of the files copied to Wireshark, so that only those are
# replaced or removed later.
$MarkerName = 'fosspcap-files.txt'
$DllNames = 'Packet.dll', 'wpcap.dll'

function Remove-WiresharkDlls {
    $marker = Join-Path $WiresharkDir $MarkerName
    if (-not (Test-Path $marker)) { return }
    $ours = @(Get-Content $marker)
    foreach ($name in $DllNames) {
        $path = Join-Path $WiresharkDir $name
        if ((Test-Path $path) -and $ours -contains (Get-FileHash $path).Hash) {
            Remove-Item $path
            Write-Host "Removed $path"
        }
    }
    Remove-Item $marker
}

function Install-WiresharkDlls {
    if (-not (Test-Path (Join-Path $WiresharkDir 'dumpcap.exe'))) { throw "Wireshark not found in $WiresharkDir" }
    $source = Join-Path $PackageDir 'x64'
    foreach ($name in $DllNames) {
        if (-not (Test-Path (Join-Path $source $name))) { throw "$name not found in $source" }
    }
    Remove-WiresharkDlls
    foreach ($name in $DllNames) {
        if (Test-Path (Join-Path $WiresharkDir $name)) { throw "$WiresharkDir already has another $name; not replacing it." }
    }
    $hashes = $DllNames | ForEach-Object { (Get-FileHash (Join-Path $source $_)).Hash }
    Set-Content -Path (Join-Path $WiresharkDir $MarkerName) -Value $hashes -Encoding ASCII
    foreach ($name in $DllNames) { Copy-Item (Join-Path $source $name) $WiresharkDir }
    Write-Host "Copied $($DllNames -join ' and ') to $WiresharkDir"
}

Assert-Elevated

if ($Uninstall) {
    if ($WiresharkDir) { Remove-WiresharkDlls }
    $code = Invoke-Native 'netcfg.exe' @('-u', $ComponentId)
    if ($code -ne 0) { Write-Warning "netcfg -u returned $code (the filter may not have been installed)." }

    foreach ($package in @(Get-InstalledPackage)) {
        $code = Invoke-Native 'pnputil.exe' @('/delete-driver', $package.Driver, '/uninstall', '/force')
        if ($code -ne 0) { Write-Warning "pnputil returned $code for $($package.Driver)." }
    }

    # The certificate of the package that this script belongs to.
    foreach ($file in @(Get-ChildItem -Path $PSScriptRoot -Recurse -Filter *.cer)) {
        $thumbprint = [Security.Cryptography.X509Certificates.X509Certificate2]::new($file.FullName).Thumbprint
        foreach ($store in $CertificateStores) {
            $path = Join-Path $store $thumbprint
            if (Test-Path $path) {
                Remove-Item $path
                Write-Host "Removed the test certificate from $store"
            }
        }
    }

    Write-Report
    return
}

if (-not (Test-TestSigning)) {
    throw 'Test signing is not enabled. Run "bcdedit /set testsigning on" (Secure Boot must be off) and reboot.'
}

# The build output has a second copy of the INF file, without a catalog.
$inf = Get-ChildItem -Path $PackageDir -Recurse -Filter $InfName |
    Where-Object {
        (Test-Path (Join-Path $_.DirectoryName 'fosspcap.sys')) -and
        (Test-Path (Join-Path $_.DirectoryName 'fosspcap.cat'))
    } |
    Select-Object -First 1
if (-not $inf) { throw "No folder with $InfName, fosspcap.sys and fosspcap.cat under $PackageDir" }
$certificate = Get-ChildItem -Path $PackageDir -Recurse -Filter *.cer | Select-Object -First 1
if (-not $certificate) { throw "No test certificate (*.cer) found under $PackageDir" }

Write-Host "Trusting test certificate $($certificate.Name) for this machine"
foreach ($store in $CertificateStores) {
    [void](Import-Certificate -FilePath $certificate.FullName -CertStoreLocation $store)
}

# An NDIS filter must be installed through INetCfg; netcfg.exe is the in-box tool.
$code = Invoke-Native 'netcfg.exe' @('-l', $inf.FullName, '-c', 's', '-i', $ComponentId)
Write-Report
if ($code -ne 0) { throw "netcfg failed with exit code $code." }
if ($WiresharkDir) { Install-WiresharkDlls }
