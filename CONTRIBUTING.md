# Contributing to FOSSPcap

## Clean-room rule

FOSSPcap must stay free of code derived from Npcap, which is distributed under a
licence that forbids reuse. This rule is not negotiable:

- **Do not read, copy or port source code from the Npcap repository or any fork
  of it**, including its SDK headers. If you have studied that code closely,
  please do not contribute to the corresponding part of FOSSPcap.
- Behaviour may be learned from public documentation and from the source of
  software that *uses* the capture API: libpcap, Wireshark, Nmap, libdnet, Scapy.
- Code may be reused from libpcap and WinPcap (both BSD-licensed). Keep the
  original copyright notices and record the origin in `NOTICE`.
- Do not copy code from Microsoft's driver samples (MS-PL) into BSD-licensed
  files, and do not add GPL-licensed code.

Say in the pull request where any non-original code or interface definition
comes from.

## Licence of contributions

Contributions are accepted under the BSD 3-Clause licence in `LICENSE`.

## Workflow

- Branch from `main`; name branches `feat/…`, `fix/…`, `docs/…` or `chore/…`.
- Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/).
- Run the host tests before pushing:

  ```sh
  cmake -S . -B build -G Ninja -DFOSSPCAP_HOST_TESTS=ON
  cmake --build build && ctest --test-dir build --output-on-failure
  ```

- Kernel code must be HVCI-compatible: no executable pool, no JIT, and every
  length that comes from user mode is validated before use.

## Reporting security issues

Please report vulnerabilities privately through GitHub's "Report a vulnerability"
feature rather than in a public issue.
