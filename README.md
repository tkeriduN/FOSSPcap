# FOSSPcap

A free and open-source packet capture and injection stack for Windows, licensed
under BSD-3-Clause. The goal is a functional equivalent of Npcap that anyone may
use, bundle and install silently: a kernel driver, `Packet.dll`, `wpcap.dll` and
an installer, so that tools such as Wireshark and Nmap can capture and send
link-layer traffic.

> **Status: pre-alpha.** Nothing here is usable yet. The driver is an empty
> pass-through filter and `Packet.dll` is a stub. Do not install it on a machine
> you care about.

## Goals

- Link-layer capture and injection on Windows 10 and 11, x64 and ARM64
  (with x86 DLLs for 32-bit applications).
- Loopback capture and injection.
- A `wpcap.dll` built from unmodified upstream [libpcap](https://github.com/the-tcpdump-group/libpcap).
- A silent installer with no usage or redistribution limits.
- An optional compatibility mode that exposes the interface names existing
  software looks for, so unmodified Wireshark and Nmap work.

## Not goals

- Windows 7, 8 and 8.1. A newly built kernel driver can no longer be signed for
  them.
- Reusing Npcap code. See the clean-room rule in [CONTRIBUTING.md](CONTRIBUTING.md).

## Layout

| Path | Contents |
|---|---|
| `core/` | Portable C shared by the driver and host tests: BPF interpreter and validator, ring buffer, record format |
| `driver/` | `fosspcap.sys`, an NDIS 6 lightweight filter driver |
| `include/` | `Packet32.h`, the SDK header for `Packet.dll` |
| `packetdll/` | `Packet.dll` |
| `wpcap/libpcap` | Upstream libpcap, pinned as a git submodule |
| `scripts/vm/` | Scripts for installing development builds on a test VM |
| `tests/` | Host unit tests and fuzzers |

## Building

The portable core and its tests build anywhere with CMake and a C11 compiler:

```sh
cmake -S . -B build -G Ninja -DFOSSPCAP_HOST_TESTS=ON
cmake --build build
ctest --test-dir build --output-on-failure
```

Everything Windows-specific is built by GitHub Actions; see
[.github/workflows/build.yml](.github/workflows/build.yml) for the exact steps.
The driver needs Visual Studio with the Windows Driver Kit, restored from NuGet
(`nuget restore packages.config -PackagesDirectory packages`).

## Driver signing

Windows 10 and 11 only load kernel drivers signed by Microsoft. Development
builds are test-signed and load only on machines with test signing enabled
(`bcdedit /set testsigning on`, Secure Boot off). There are no production-signed
releases yet.

## Licence and trademarks

BSD-3-Clause; see [LICENSE](LICENSE) and [NOTICE](NOTICE).

FOSSPcap is an independent project. It is not affiliated with, endorsed by or
derived from Npcap or the Nmap Project. "Npcap" and "Nmap" are trademarks of
their respective owners and are mentioned only to describe interoperability.
