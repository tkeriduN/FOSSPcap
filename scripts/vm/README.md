# Testing development builds on a VM

Development builds are test-signed and install a kernel driver. Use a disposable
virtual machine and take a snapshot before every install.

## Preparing the VM (once)

1. Windows 11 x64, Secure Boot **off** in the VM firmware settings.
2. In an elevated prompt: `bcdedit /set testsigning on`, then reboot.
   "Test Mode" appears in the corner of the desktop.
3. Install Wireshark and Nmap **without** their bundled capture driver (Npcap).
4. Take a snapshot.

## Installing and testing a build

1. Download the `vm-package-x64` artifact from the GitHub Actions run and
   extract it, for example to `C:\temp\vm-package-x64`. It has the driver, the
   DLLs, the test programs and these scripts.
2. In an elevated PowerShell in that folder:

   ```powershell
   Set-ExecutionPolicy -Scope Process Bypass
   .\install-dev.ps1 -PackageDir . -WiresharkDir "$env:ProgramFiles\Wireshark"
   .\test-driver.ps1
   ```

3. To remove everything again:
   `.\install-dev.ps1 -Uninstall -WiresharkDir "$env:ProgramFiles\Wireshark"`.

The scripts write `fosspcap-vm-report.txt` and `fosspcap-test-report.txt`. Attach
them when reporting results.

## Checklist for milestones 3 and 4 (sending, promiscuous mode, compatibility, loopback)

GitHub Actions already runs `test-driver.ps1` on Windows Server 2025, with the
Driver Verifier checks that can be turned on without a reboot. This list is for
what cannot be tested there. Run the steps in order and note anything
unexpected, especially a bug check (blue screen) or loss of network
connectivity. Only scan machines that you are allowed to scan.

Nmap's installer only runs unattended if Npcap is there, which is why Nmap is
tested here: run the installer by hand and deselect Npcap.

| # | Step | Expected |
|---|---|---|
| 1 | Install with `-NpcapCompat` added to the command above, then `.\test-driver.ps1` | `ALL PASSED` |
| 2 | Start Wireshark as administrator | The start page lists the network adapters with traffic graphs |
| 3 | As administrator: `nmap -sn <your network>`, for example `192.168.1.0/24` | Finds the machines that are on, with their MAC addresses |
| 4 | As administrator: `nmap -sS -O <another machine of yours>` | Lists open ports and guesses the operating system |
| 5 | Promiscuous mode, see below | As described there |
| 6 | As administrator: `nmap localhost`, `nmap -sS 127.0.0.1`, `nmap -6 -sS ::1` and `nmap -sS <the VM's own address>` | Each lists the open ports of the VM, for example 135 and 445 |
| 7 | Capture on "Adapter for loopback capture" in Wireshark while step 6 is repeated | The scans are shown, with both questions and answers |
| 8 | With that capture running: `Restart-Service BFE -Force`, wait ten seconds, `nmap -sS 127.0.0.1`. This turns the Windows firewall off for a moment. If Windows refuses to restart the service, note that and go on | The scan works and is shown in the capture that was already running. Afterwards `Get-Service mpssvc` says `Running`; if not, start it |
| 9 | `verifier /flags 0x020209BB /driver fosspcap.sys`, reboot | The driver loads. The flags are the standard checks and those for compatibility with memory integrity |
| 10 | `.\test-driver.ps1 -DisableAdapter -FuzzSeconds 600`. This also sends while the adapter is disabled | `ALL PASSED`; the report lists the verifier options |
| 11 | Repeat steps 3, 4, 6 and 8 | As before |
| 12 | `.\test-driver.ps1 -Uninstall` | `ALL PASSED` |
| 13 | `verifier /reset`, reboot | - |
| 14 | With FOSSPcap **not** installed, turn on Memory integrity (Windows Security > Device security > Core isolation), reboot | Windows starts and `install-dev.ps1 -Uninstall` reports `HVCI running: True`. If not, the VM does not support it: skip step 15 |
| 15 | Install, reboot, `.\test-driver.ps1` | `ALL PASSED`, and still `HVCI running: True` |

### Promiscuous mode

This needs frames for a computer that does not exist, which the virtual switch
passes on to everybody. On a Linux machine on the same bridge, as root, with an
unused address of the network:

```sh
ip neigh replace 192.168.1.250 lladdr 02:46:50:00:00:02 nud permanent dev eth0
ping 192.168.1.250
```

1. In Wireshark, capture with the filter `ether host 02:46:50:00:00:02` and
   "promiscuous mode" ticked in Capture > Options: the requests are shown.
2. The same without promiscuous mode: nothing is shown.
3. Both at once, in two Wireshark windows: only the first shows them.
4. With the first capture running, in an elevated prompt: `pktmon start --capture`,
   wait ten seconds, `pktmon stop`, `pktmon etl2txt PktMon.etl`. The text file shows
   the frames at the network adapter, but not at the TCP/IP components
   (`pktmon list --all` tells which number is which).

Remove the entry afterwards: `ip neigh del 192.168.1.250 dev eth0`.

If step 1 shows nothing, check with `tcpdump` on the host that the frames reach
the VM's port: a firewall or a bridge that has learnt all addresses may stop them.
