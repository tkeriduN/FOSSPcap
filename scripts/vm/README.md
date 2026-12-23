# Testing development builds on a VM

Development builds are test-signed and install a kernel driver. Use a disposable
virtual machine and take a snapshot before every install.

## Preparing the VM (once)

1. Windows 11 x64, Secure Boot **off** in the VM firmware settings.
2. In an elevated prompt: `bcdedit /set testsigning on`, then reboot.
   "Test Mode" appears in the corner of the desktop.
3. Install Wireshark and Nmap **without** their bundled capture driver.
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

## Milestone 2 checklist (capture)

GitHub Actions already runs `test-driver.ps1` on Windows Server 2025, with the
Driver Verifier checks that can be turned on without a reboot. This list is for
what cannot be tested there. Run the steps in order and note anything
unexpected, especially a bug check (blue screen) or loss of network
connectivity.

| # | Step | Expected |
|---|---|---|
| 1 | Install, then `.\test-driver.ps1` | `ALL PASSED` |
| 2 | Start Wireshark as administrator, open Capture > Options (Ctrl+K), capture on the network adapter, browse the web, `ping` the gateway | Each request and reply is shown once; the network works as before |
| 3 | Stop and restart the capture, with the capture filter `icmp` | Stops at once; only ICMP is shown |
| 4 | `verifier /flags 0x020209BB /driver fosspcap.sys`, reboot | The driver loads. The flags are the standard checks and those for compatibility with memory integrity |
| 5 | `.\test-driver.ps1 -DisableAdapter -FuzzSeconds 600` | `ALL PASSED`; the report lists the verifier options |
| 6 | Sleep and resume the VM during a Wireshark capture, if supported | The network works; the capture goes on or ends with an error |
| 7 | `.\test-driver.ps1 -Uninstall` | `ALL PASSED` |
| 8 | `verifier /reset`, reboot | - |
| 9 | With FOSSPcap **not** installed, turn on Memory integrity (Windows Security > Device security > Core isolation), reboot | Windows starts and `install-dev.ps1 -Uninstall` reports `HVCI running: True`. If not, the VM does not support it: skip step 10 |
| 10 | Install, reboot, `.\test-driver.ps1` | `ALL PASSED`, and still `HVCI running: True` |

Wireshark's start page says that local interfaces are unavailable. It only looks
for a running service called `npcap` or `npf`; capturing works regardless.
