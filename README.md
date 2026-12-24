# FOSSPcap

A free and open-source packet capture and injection stack for Windows, licensed
under BSD-3-Clause. The goal is a functional equivalent of Npcap that anyone may
use, bundle and install silently: a kernel driver, `Packet.dll`, `wpcap.dll` and
an installer, so that tools such as Wireshark and Nmap can capture and send
link-layer traffic.

> **Status: pre-alpha, test machines only.** Live capture works, including in
> Wireshark, but builds are test-signed and there is no installer. Do not install
> it on a machine you care about.

What does not work yet:

- Sending packets, and therefore Nmap's raw scans.
- Promiscuous mode. Programs that ask for it carry on without it, and see what
  the computer itself sends and receives, broadcast and multicast included.
- Wireshark's start page lists no interfaces, because it looks for a service with
  Npcap's name. Capture > Options lists them.
- Loopback traffic, and Wi-Fi monitor mode.
- Capture without administrator rights.
- VLAN tags that the network adapter has removed are not shown. With offloading,
  packets can appear larger than on the wire and outgoing ones without a final
  checksum.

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
| `include/` | `Packet32.h`, the SDK header for `Packet.dll`, and the interface between it and the driver |
| `packetdll/` | `Packet.dll` |
| `wpcap/libpcap` | Upstream libpcap, pinned as a git submodule |
| `scripts/vm/` | Scripts for installing and testing development builds on a test VM |
| `tests/` | Host unit tests and fuzzers, and programs that test an installed driver |

## Building

The portable core and its tests build anywhere with CMake and a C11 compiler:

```sh
cmake -S . -B build -G Ninja -DFOSSPCAP_HOST_TESTS=ON
cmake --build build
ctest --test-dir build --output-on-failure
```

Everything Windows-specific is built by GitHub Actions; see
[.github/workflows/build.yml](.github/workflows/build.yml) for the exact steps.
Every run also installs the driver on the build machine and captures with it
under Driver Verifier. The driver needs Visual Studio with the Windows Driver Kit, restored from NuGet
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
