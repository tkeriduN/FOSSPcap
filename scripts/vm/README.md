# Testing development builds on a VM

Development builds are test-signed and install a kernel driver. Use a disposable
virtual machine and take a snapshot before every install.

## Preparing the VM (once)

1. Windows 11 x64, Secure Boot **off** in the VM firmware settings.
2. In an elevated prompt: `bcdedit /set testsigning on`, then reboot.
   "Test Mode" appears in the corner of the desktop.
3. Install Wireshark and Nmap **without** their bundled capture driver.
4. Take a snapshot.

## Installing a build

1. Download the `driver-x64-Release` artifact from the GitHub Actions run and
   extract it, for example to `C:\temp\driver-x64-Release`.
2. In an elevated PowerShell:

   ```powershell
   Set-ExecutionPolicy -Scope Process Bypass
   .\install-dev.ps1 -PackageDir C:\temp\driver-x64-Release
   ```

3. To remove it: `.\install-dev.ps1 -Uninstall`.

Each run writes `fosspcap-vm-report.txt`. Attach it when reporting results.

## Milestone 0 checklist (empty filter)

The driver does nothing yet; this checks that it can be installed, loaded and
removed safely. Run the steps in order and note anything unexpected, especially
a bug check (blue screen) or loss of network connectivity.

| # | Step | Expected |
|---|---|---|
| 1 | Install | Report shows the service `Running` and one binding per Ethernet adapter |
| 2 | Browse the web, `ping` the gateway | Network works as before |
| 3 | Disable and re-enable the network adapter | Adapter comes back, network works |
| 4 | Sleep and resume the VM, if supported | Network works |
| 5 | `verifier /standard /driver fosspcap.sys`, reboot, repeat steps 2-4 | No bug check |
| 6 | Turn on Memory integrity (Windows Security > Device security > Core isolation), reboot | Driver still loads; report shows `HVCI running: True` |
| 7 | Uninstall | Report shows `Service: not installed` and no driver store package; network works |
| 8 | `verifier /reset`, reboot | - |
