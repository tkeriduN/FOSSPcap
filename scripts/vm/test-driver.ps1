<#
.SYNOPSIS
    Tests an installed FOSSPcap development build: capturing and sending through
    wpcap.dll and random requests to the driver.

.DESCRIPTION
    FOR TEST MACHINES ONLY. Run it from the extracted "vm-package-x64" artifact
    after install-dev.ps1, in an elevated PowerShell. The tests make TCP
    connections to -TargetHost.

    Random packets are sent from the computer to itself.

    The tests also send an ARP request to the next hop and a few thousand small
    frames to an invented address. Random frames are only sent if -SendAdapter
    names an adapter for them; use one that leads to no network.

    -DisableAdapter also disables the network adapter during a capture and
    enables it again. -Uninstall ends by removing the driver during a capture.

    The results are written to -ReportPath, line by line, so that the last test
    started can be seen after a bug check.

    SPDX-License-Identifier: BSD-3-Clause

.EXAMPLE
    .\test-driver.ps1 -DisableAdapter -FuzzSeconds 600
#>
[CmdletBinding()]
param(
    [string]$TargetHost = 'www.msftconnecttest.com',
    [int]$TargetPort = 80,
    [int]$FuzzSeconds = 60,
    [string]$SendAdapter,
    [switch]$DisableAdapter,
    [switch]$Uninstall,
    [string]$WiresharkDir = (Join-Path $env:ProgramFiles 'Wireshark'),
    [string]$ReportPath = (Join-Path (Get-Location) 'fosspcap-test-report.txt')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:Failures = [System.Collections.Generic.List[string]]::new()

function Write-Line {
    param([string]$Text)
    Write-Host $Text
    Add-Content -Path $ReportPath -Value $Text -Encoding UTF8
}

function Invoke-Test {
    param([string]$Name, [string]$File, [string[]]$Arguments = @())
    Write-Line ''
    Write-Line "== $Name ($(Get-Date -Format T))"
    # Windows PowerShell turns a line on stderr into an exception under 'Stop'.
    $ErrorActionPreference = 'Continue'
    & $File @Arguments 2>&1 | ForEach-Object { Write-Line "  $_" }
    $code = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
    Add-Result $Name ($code -eq 0) "exit code $code"
}

function Add-Result {
    param([string]$Name, [bool]$Passed, [string]$Detail)
    if ($Passed) {
        Write-Line "PASS  $Name"
    } else {
        Write-Line "FAIL  $Name ($Detail)"
        $script:Failures.Add($Name)
    }
}

function Wait-Network {
    # Waits for the network to work (again).
    $deadline = (Get-Date).AddSeconds(90)
    while ((Get-Date) -lt $deadline) {
        $client = [System.Net.Sockets.TcpClient]::new()
        try {
            $client.Connect($TargetHost, $TargetPort)
            return $true
        } catch {
            Start-Sleep -Seconds 2
        } finally {
            $client.Dispose()
        }
    }
    return $false
}

function Test-Removal {
    # Runs $Action while a capture is open; the capture must end with an error.
    param([string]$Name, [scriptblock]$Action)
    Write-Line ''
    Write-Line "== $Name ($(Get-Date -Format T))"
    $output = [System.IO.Path]::GetTempFileName()
    $process = Start-Process -FilePath (Join-Path $PSScriptRoot 'x64\fptest.exe') -PassThru -NoNewWindow `
        -ArgumentList '--until-removed', $TargetHost, $TargetPort -RedirectStandardOutput $output
    $null = $process.Handle # keeps the exit code available
    $deadline = (Get-Date).AddSeconds(20)
    while (-not (Select-String -Path $output -Pattern '^ready' -Quiet) -and (Get-Date) -lt $deadline) {
        Start-Sleep -Milliseconds 200
    }
    $ready = [bool](Select-String -Path $output -Pattern '^ready' -Quiet)
    & $Action
    if (-not $process.WaitForExit(60000)) { $process.Kill(); $process.WaitForExit() }
    Get-Content $output | ForEach-Object { Write-Line "  $_" }
    Remove-Item $output -ErrorAction SilentlyContinue
    Add-Result $Name ($ready -and $process.ExitCode -eq 0) "ready: $ready, exit code $($process.ExitCode)"
}

function Start-LoopbackTraffic {
    # Captures and sends inside the computer until Stop-LoopbackTraffic.
    $info = [Diagnostics.ProcessStartInfo]::new((Join-Path $PSScriptRoot 'x64\looptest.exe'), '--traffic')
    $info.UseShellExecute = $false
    $info.RedirectStandardInput = $true
    $info.RedirectStandardOutput = $true
    $process = [Diagnostics.Process]::Start($info)
    Write-Line "  loopback traffic: $($process.StandardOutput.ReadLine())"
    return $process
}

function Stop-LoopbackTraffic {
    param([Diagnostics.Process]$Process, [string]$Name)
    Write-Line ''
    Write-Line "== $Name ($(Get-Date -Format T))"
    $working = -not $Process.HasExited
    if ($working) {
        $Process.StandardInput.WriteLine('stop')
        $Process.StandardInput.Close()
    }
    if (-not $Process.WaitForExit(30000)) { $Process.Kill(); $Process.WaitForExit() }
    $Process.StandardOutput.ReadToEnd().TrimEnd() -split "`r?`n" | ForEach-Object { Write-Line "  $_" }
    Add-Result $Name ($working -and $Process.ExitCode -eq 0) "exit code $($Process.ExitCode)"
}

function Test-LocalConnection {
    # Whether a connection inside the computer works.
    $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
    $client = [Net.Sockets.TcpClient]::new()
    try {
        $listener.Start()
        $client.Connect('127.0.0.1', $listener.LocalEndpoint.Port)
        return $client.Connected
    } catch {
        Write-Line "  $_"
        return $false
    } finally {
        $client.Dispose()
        $listener.Stop()
    }
}

function Test-WiresharkLoopback {
    # The same with traffic inside the computer.
    $name = 'live capture of loopback with Wireshark''s dumpcap'
    Write-Line ''
    Write-Line "== $name ($(Get-Date -Format T))"
    $file = Join-Path ([System.IO.Path]::GetTempPath()) 'fosspcap-loop.pcapng'
    Remove-Item $file -ErrorAction SilentlyContinue
    $process = Start-Process -FilePath $dumpcap -PassThru -NoNewWindow -ArgumentList '-q', '-i', '\Device\NPF_Loopback',
        '-a', 'duration:6', '-w', "`"$file`""
    $null = $process.Handle
    Start-Sleep -Seconds 3
    $null = Test-LocalConnection
    if (-not $process.WaitForExit(30000)) { $process.Kill(); $process.WaitForExit() }
    $ErrorActionPreference = 'Continue'
    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
    $lines = @(& (Join-Path $WiresharkDir 'tshark.exe') -r $file -Y 'null && ip.addr == 127.0.0.1 && tcp.flags.syn == 1' 2>&1)
    $ErrorActionPreference = 'Stop'
    $lines | Select-Object -First 6 | ForEach-Object { Write-Line "  $_" }
    $syn = @($lines -match 'SYN')
    Add-Result $name ($process.ExitCode -eq 0 -and $syn.Count -ge 2) "exit code $($process.ExitCode), $($syn.Count) packets"
    Remove-Item $file -ErrorAction SilentlyContinue
}

function Get-TargetAdapter {
    # The network adapter that leads to the target.
    $address = [System.Net.Dns]::GetHostAddresses($TargetHost) |
        Where-Object AddressFamily -eq 'InterNetwork' | Select-Object -First 1
    $route = Find-NetRoute -RemoteIPAddress $address.IPAddressToString | Select-Object -First 1
    return Get-NetAdapter -InterfaceIndex $route.InterfaceIndex
}

function Test-Wireshark {
    # Captures to a file with dumpcap and reads it with tshark.
    $name = 'live capture with Wireshark''s dumpcap'
    Write-Line ''
    Write-Line "== $name ($(Get-Date -Format T))"
    $file = Join-Path ([System.IO.Path]::GetTempPath()) 'fosspcap-test.pcapng'
    Remove-Item $file -ErrorAction SilentlyContinue
    $device = "\Device\NPF_$((Get-TargetAdapter).InterfaceGuid)"
    $process = Start-Process -FilePath $dumpcap -PassThru -NoNewWindow -ArgumentList '-q', '-i', $device,
        '-a', 'duration:8', '-w', "`"$file`""
    $null = $process.Handle
    Start-Sleep -Seconds 3
    $null = Wait-Network
    if (-not $process.WaitForExit(30000)) { $process.Kill(); $process.WaitForExit() }
    $ErrorActionPreference = 'Continue'
    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 # what tshark writes
    $filter = "tcp.flags.syn == 1 && tcp.port == $TargetPort"
    $lines = @(& (Join-Path $WiresharkDir 'tshark.exe') -r $file -Y $filter 2>&1)
    $ErrorActionPreference = 'Stop'
    $lines | ForEach-Object { Write-Line "  $_" }
    # At least the SYN and the SYN-ACK.
    $syn = @($lines -match 'SYN')
    Add-Result $name ($process.ExitCode -eq 0 -and $syn.Count -ge 2) "exit code $($process.ExitCode), $($syn.Count) packets"
    Remove-Item $file -ErrorAction SilentlyContinue
}

Set-Content -Path $ReportPath -Value "FOSSPcap test report  $(Get-Date -Format s)" -Encoding UTF8
$os = Get-CimInstance Win32_OperatingSystem
Write-Line "OS: $($os.Caption) $($os.Version) $($os.OSArchitecture)"
$service = Get-CimInstance Win32_SystemDriver -Filter "Name='fosspcap'"
$state = if ($service) { $service.State } else { 'not installed' }
Add-Result 'the driver is running' ($state -eq 'Running') $state
if ($state -ne 'Running') { throw 'Install the driver first, with install-dev.ps1.' }

foreach ($arch in 'x64', 'x86') {
    Invoke-Test "capture, $arch" (Join-Path $PSScriptRoot "$arch\fptest.exe") @($TargetHost, "$TargetPort")
}
foreach ($arch in 'x64', 'x86') {
    Invoke-Test "traffic inside the computer, $arch" (Join-Path $PSScriptRoot "$arch\looptest.exe")
}
$compat = Get-CimInstance Win32_Service -Filter "Name='npcap'"
if ($compat -and $compat.PathName -like '*fosspcap-compat.exe*') {
    Add-Result 'the npcap service is running' ($compat.State -eq 'Running') $compat.State
    $parameters = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\npcap\Parameters'
    Add-Result 'Nmap is told about loopback' ($parameters.LoopbackSupport -eq 1 -and $parameters.DltNull -eq 1) "$parameters"
    # Programs for Npcap add these folders to their search path.
    foreach ($arch in @{ x64 = 'System32' }, @{ x86 = 'SysWOW64' }) {
        $name = [string]@($arch.Keys)[0]
        $folder = Join-Path $env:SystemRoot "$($arch[$name])\Npcap"
        $alone = New-Item -ItemType Directory (Join-Path ([IO.Path]::GetTempPath()) "fosspcap-$name") -Force
        Copy-Item (Join-Path $PSScriptRoot "$name\fptest.exe") $alone
        $path = $env:PATH
        $env:PATH = "$folder;$path"
        Invoke-Test "capture with the DLLs in $folder" (Join-Path $alone 'fptest.exe') @($TargetHost, "$TargetPort")
        $env:PATH = $path
        Remove-Item $alone -Recurse
    }
} else {
    Write-Line 'SKIP  Npcap compatibility (not installed)'
}

Invoke-Test 'libpcap findalldevstest' (Join-Path $PSScriptRoot 'x64\findalldevstest.exe')

$dumpcap = Join-Path $WiresharkDir 'dumpcap.exe'
if (Test-Path $dumpcap) {
    Invoke-Test 'dumpcap -D' $dumpcap @('-D')
    Test-Wireshark
    Test-WiresharkLoopback
} else {
    Write-Line "SKIP  dumpcap (not found in $WiresharkDir)"
}

$fuzz = @("$FuzzSeconds")
if ($SendAdapter) {
    $fuzz += (Get-NetAdapter -Name $SendAdapter).InterfaceGuid
} else {
    Write-Line 'SKIP  random frames (no -SendAdapter)'
}
Invoke-Test "random requests, $FuzzSeconds s" (Join-Path $PSScriptRoot 'x64\fuzz_ioctl.exe') $fuzz
Invoke-Test "random requests and packets inside the computer, $FuzzSeconds s" (Join-Path $PSScriptRoot 'x64\fuzz_ioctl.exe') @("$FuzzSeconds", 'loopback')
Invoke-Test 'traffic inside the computer after random requests' (Join-Path $PSScriptRoot 'x64\looptest.exe')
Invoke-Test 'capture after random requests' (Join-Path $PSScriptRoot 'x64\fptest.exe') @($TargetHost, "$TargetPort")

Write-Line ''
Write-Line '== Driver Verifier'
$ErrorActionPreference = 'Continue'
verifier.exe /query 2>&1 | Where-Object { $_ -match '\[X\] 0x|MODULE|:\s+\(?\s*[1-9]|No drivers' } | ForEach-Object { Write-Line "  $_" }
$ErrorActionPreference = 'Stop'

if ($DisableAdapter) {
    $adapter = Get-TargetAdapter
    try {
        Test-Removal "capture and send while $($adapter.Name) is disabled" { Disable-NetAdapter -Name $adapter.Name -Confirm:$false }
    } finally {
        Enable-NetAdapter -Name $adapter.Name -Confirm:$false
    }
    Add-Result 'the network works after enabling the adapter' (Wait-Network) 'no connection'
    Invoke-Test 'capture after enabling the adapter' (Join-Path $PSScriptRoot 'x64\fptest.exe') @($TargetHost, "$TargetPort")
}

if ($Uninstall) {
    # The capture is in promiscuous mode. Windows may not know about it, though.
    $adapterName = (Get-TargetAdapter).Name
    $before = (Get-NetAdapter -Name $adapterName).PromiscuousMode
    # Uninstalling does not end this one: the driver leaves when its last handle is closed.
    $loopback = Start-LoopbackTraffic
    Test-Removal 'capture and send while the driver is uninstalled' {
        Write-Line "  promiscuous mode according to Windows: $before, during the capture $((Get-NetAdapter -Name $adapterName).PromiscuousMode)"
        & (Join-Path $PSScriptRoot 'install-dev.ps1') -Uninstall -WiresharkDir $WiresharkDir
    }
    Stop-LoopbackTraffic $loopback 'loopback capture while the driver is uninstalled'
    $deadline = (Get-Date).AddSeconds(20)
    do {
        Start-Sleep -Seconds 1
        $left = Get-CimInstance Win32_SystemDriver -Filter "Name='fosspcap'"
    } while ($left -and (Get-Date) -lt $deadline)
    Add-Result 'connections inside the computer work after uninstalling' (Test-LocalConnection) 'no connection'
    $detail = if ($left) { "still $($left.State)" } else { '' }
    Add-Result 'the driver is gone' (-not $left) $detail
    $leftovers = @(Get-ChildItem $PSScriptRoot -Recurse -Filter *.cer | ForEach-Object {
        $thumbprint = [Security.Cryptography.X509Certificates.X509Certificate2]::new($_.FullName).Thumbprint
        Get-ChildItem Cert:\LocalMachine\Root, Cert:\LocalMachine\TrustedPublisher | Where-Object Thumbprint -eq $thumbprint
    }) + @(Get-ChildItem (Join-Path $WiresharkDir 'fosspcap-files.txt') -ErrorAction SilentlyContinue)
    if ($compat -and $compat.PathName -like '*fosspcap-compat.exe*') {
        $leftovers += @(Get-Service npcap -ErrorAction SilentlyContinue)
        $leftovers += @(Get-Item "$env:SystemRoot\System32\Npcap", "$env:SystemRoot\SysWOW64\Npcap" -ErrorAction SilentlyContinue)
    }
    Add-Result 'no certificate, service or DLLs are left' ($leftovers.Count -eq 0) "$($leftovers.Count) left"
    Add-Result 'the network works after uninstalling' (Wait-Network) 'no connection'
    $after = (Get-NetAdapter -Name $adapterName).PromiscuousMode
    Add-Result 'promiscuous mode is as before' ($after -eq $before) "before: $before, after: $after"
}

$dumps = @(Get-ChildItem "$env:SystemRoot\Minidump", "$env:SystemRoot\MEMORY.DMP" -ErrorAction SilentlyContinue)
Write-Line ''
Write-Line "Crash dumps on this machine: $($dumps.Count)"
foreach ($d in $dumps) { Write-Line "  $($d.FullName) $($d.LastWriteTime)" }

Write-Line ''
if ($script:Failures.Count -eq 0) {
    Write-Line 'ALL PASSED'
} else {
    Write-Line "FAILED: $($script:Failures -join '; ')"
}
Write-Host "Report written to $ReportPath"
exit [int]($script:Failures.Count -ne 0)
