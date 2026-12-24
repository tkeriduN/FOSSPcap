<#
.SYNOPSIS
    Adds a "Microsoft KM-TEST Loopback Adapter", a network adapter without a
    network, for test-driver.ps1 -SendAdapter.

.DESCRIPTION
    FOR TEST MACHINES ONLY. Uses the driver that comes with Windows, and does
    what "devcon install netloop.inf *MSLOOP" does. Remove the adapter with Device
    Manager. Run it in an elevated PowerShell.

    SPDX-License-Identifier: BSD-3-Clause
#>
[CmdletBinding()]
param([string]$Name = 'FOSSPcap test')

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;

public static class FosspcapDevice
{
    [StructLayout(LayoutKind.Sequential)]
    struct SP_DEVINFO_DATA { public int cbSize; public Guid ClassGuid; public int DevInst; public IntPtr Reserved; }

    [DllImport("setupapi.dll", SetLastError = true)]
    static extern IntPtr SetupDiCreateDeviceInfoList(ref Guid cls, IntPtr parent);
    [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool SetupDiCreateDeviceInfoW(IntPtr set, string name, ref Guid cls, string description, IntPtr parent, int flags, ref SP_DEVINFO_DATA data);
    [DllImport("setupapi.dll", SetLastError = true)]
    static extern bool SetupDiSetDeviceRegistryPropertyW(IntPtr set, ref SP_DEVINFO_DATA data, int property, byte[] buffer, int size);
    [DllImport("setupapi.dll", SetLastError = true)]
    static extern bool SetupDiCallClassInstaller(int function, IntPtr set, ref SP_DEVINFO_DATA data);
    [DllImport("setupapi.dll", SetLastError = true)]
    static extern bool SetupDiDestroyDeviceInfoList(IntPtr set);
    [DllImport("newdev.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool UpdateDriverForPlugAndPlayDevicesW(IntPtr parent, string hardwareId, string inf, int flags, out bool reboot);

    static void Check(bool ok) { if (!ok) throw new Win32Exception(Marshal.GetLastWin32Error()); }

    public static void Install(string hardwareId, string inf)
    {
        const int DICD_GENERATE_ID = 1, SPDRP_HARDWAREID = 1, DIF_REGISTERDEVICE = 0x19;
        Guid net = new Guid("4d36e972-e325-11ce-bfc1-08002be10318");
        SP_DEVINFO_DATA data = new SP_DEVINFO_DATA();
        data.cbSize = Marshal.SizeOf(typeof(SP_DEVINFO_DATA));
        IntPtr set = SetupDiCreateDeviceInfoList(ref net, IntPtr.Zero);
        Check(set != new IntPtr(-1));
        try {
            byte[] id = Encoding.Unicode.GetBytes(hardwareId + "\0\0");
            bool reboot;
            Check(SetupDiCreateDeviceInfoW(set, "Net", ref net, null, IntPtr.Zero, DICD_GENERATE_ID, ref data));
            Check(SetupDiSetDeviceRegistryPropertyW(set, ref data, SPDRP_HARDWAREID, id, id.Length));
            Check(SetupDiCallClassInstaller(DIF_REGISTERDEVICE, set, ref data));
            Check(UpdateDriverForPlugAndPlayDevicesW(IntPtr.Zero, hardwareId, inf, 0, out reboot));
        } finally {
            SetupDiDestroyDeviceInfoList(set);
        }
    }
}
'@

$before = @(Get-NetAdapter | ForEach-Object InterfaceGuid)
[FosspcapDevice]::Install('*MSLOOP', "$env:SystemRoot\INF\netloop.inf")

$deadline = (Get-Date).AddSeconds(30)
do {
    Start-Sleep -Milliseconds 500
    $adapter = Get-NetAdapter | Where-Object InterfaceGuid -NotIn $before | Select-Object -First 1
} while (-not $adapter -and (Get-Date) -lt $deadline)
if (-not $adapter) { throw 'The loopback adapter did not appear.' }

$adapter | Rename-NetAdapter -NewName $Name
Get-NetAdapter -Name $Name | Format-List Name, InterfaceDescription, InterfaceGuid, Status, MediaType, MtuSize
