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

    -NpcapCompat makes programs written for Npcap work unmodified: it installs a
    service named "npcap", which Wireshark's start page and Nmap look for, and
    puts the DLLs in System32\Npcap and SysWOW64\Npcap. It refuses to do so if
    Npcap is installed. -Uninstall always removes this. Needs "vm-package-x64".

    A report of the machine state is written after every run; attach it when
    reporting results.

    SPDX-License-Identifier: BSD-3-Clause

.EXAMPLE
    .\install-dev.ps1 -PackageDir C:\temp\vm-package-x64 -NpcapCompat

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

    [Parameter(ParameterSetName = 'Install')]
    [switch]$NpcapCompat,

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
    if (-not [Environment]::Is64BitProcess) { throw 'Run this script from a 64-bit PowerShell.' }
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

# Lists the hashes of the files copied to a folder, so that only those are
# replaced or removed later.
$MarkerName = 'fosspcap-files.txt'
$DllNames = 'Packet.dll', 'wpcap.dll'

function Remove-OurFiles {
    param([string]$Directory)
    $marker = Join-Path $Directory $MarkerName
    if (-not (Test-Path $marker)) { return }
    $ours = @(Get-Content $marker)
    foreach ($file in @(Get-ChildItem $Directory -File | Where-Object { $_.Extension -in '.dll', '.exe' })) {
        if ($ours -contains (Get-FileHash $file.FullName).Hash) {
            Remove-Item $file.FullName
            Write-Host "Removed $($file.FullName)"
        }
    }
    Remove-Item $marker
}

function Copy-OurFiles {
    param([string]$Source, [string[]]$Names, [string]$Directory)
    foreach ($name in $Names) {
        if (-not (Test-Path (Join-Path $Source $name))) { throw "$name not found in $Source" }
    }
    Remove-OurFiles $Directory
    foreach ($name in $Names) {
        if (Test-Path (Join-Path $Directory $name)) { throw "$Directory already has another $name; not replacing it." }
    }
    $hashes = $Names | ForEach-Object { (Get-FileHash (Join-Path $Source $_)).Hash }
    Set-Content -Path (Join-Path $Directory $MarkerName) -Value $hashes -Encoding ASCII
    foreach ($name in $Names) { Copy-Item (Join-Path $Source $name) $Directory }
    Write-Host "Copied $($Names -join ', ') to $Directory"
}

# Npcap compatibility: the names that Wireshark and Nmap look for.
$CompatService = 'npcap'
$CompatProgram = 'fosspcap-compat.exe'
$CompatDirs = [ordered]@{
    'x64' = "$env:SystemRoot\System32\Npcap"
    'x86' = "$env:SystemRoot\SysWOW64\Npcap"
}

function Assert-NoNpcap {
    $service = Get-CimInstance Win32_BaseService -Filter "Name='$CompatService'"
    if ($service -and $service.PathName -notlike "*\$CompatProgram*") {
        throw "Npcap is installed ($($service.PathName)). Remove it first, or leave out -NpcapCompat."
    }
    foreach ($directory in $CompatDirs.Values) {
        if ((Test-Path $directory) -and -not (Test-Path (Join-Path $directory $MarkerName))) {
            throw "$directory exists and is not FOSSPcap's. Remove Npcap first, or leave out -NpcapCompat."
        }
    }
}

function Uninstall-Compat {
    $service = Get-CimInstance Win32_BaseService -Filter "Name='$CompatService'"
    if ($service -and $service.PathName -like "*\$CompatProgram*") {
        Stop-Service $CompatService
        $code = Invoke-Native 'sc.exe' @('delete', $CompatService)
        if ($code -ne 0) { Write-Warning "sc delete returned $code." }
        # The process may live on for a moment and keep its file open.
        Get-Process ([IO.Path]::GetFileNameWithoutExtension($CompatProgram)) -ErrorAction SilentlyContinue |
            Wait-Process -Timeout 10 -ErrorAction SilentlyContinue
    }
    foreach ($directory in $CompatDirs.Values) {
        if (-not (Test-Path (Join-Path $directory $MarkerName))) { continue }
        Remove-OurFiles $directory
        if (-not (Get-ChildItem $directory)) { Remove-Item $directory }
    }
}

function Install-Compat {
    Uninstall-Compat
    foreach ($arch in $CompatDirs.Keys) {
        $directory = $CompatDirs[$arch]
        [void](New-Item -ItemType Directory $directory -Force)
        $names = if ($arch -eq 'x64') { $DllNames + $CompatProgram } else { $DllNames }
        Copy-OurFiles (Join-Path $PackageDir $arch) $names $directory
    }
    $code = Invoke-Native 'sc.exe' @('create', $CompatService,
        'binPath=', (Join-Path $CompatDirs['x64'] $CompatProgram),
        'start=', 'auto', 'depend=', $ServiceName, 'obj=', 'NT AUTHORITY\LocalService',
        'DisplayName=', 'FOSSPcap compatibility service')
    if ($code -ne 0) { throw "sc create failed with exit code $code." }
    # Nmap reads these to learn that there is \Device\NPF_Loopback. They go away with the service.
    $parameters = New-Item "HKLM:\SYSTEM\CurrentControlSet\Services\$CompatService\Parameters" -Force
    foreach ($name in 'LoopbackSupport', 'DltNull') {
        [void]($parameters | New-ItemProperty -Name $name -PropertyType DWord -Value 1)
    }
    [void](Invoke-Native 'sc.exe' @('description', $CompatService,
        'Lets programs that look for a service named npcap find FOSSPcap. This is not Npcap.'))
    Start-Service $CompatService
}

Assert-Elevated

if ($Uninstall) {
    # Before the driver, which the compatibility service depends on.
    Uninstall-Compat
    if ($WiresharkDir) { Remove-OurFiles $WiresharkDir }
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

if ($NpcapCompat) { Assert-NoNpcap }
if ($WiresharkDir -and -not (Test-Path (Join-Path $WiresharkDir 'dumpcap.exe'))) {
    throw "Wireshark not found in $WiresharkDir"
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
if ($WiresharkDir) { Copy-OurFiles (Join-Path $PackageDir 'x64') $DllNames $WiresharkDir }
if ($NpcapCompat) { Install-Compat }
