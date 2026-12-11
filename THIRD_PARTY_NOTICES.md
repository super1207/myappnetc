# Third-party notices

MyAppNet's own code is distributed under the MIT License in `LICENSE`.
Third-party components retain their own copyrights and licenses.

This C implementation is a port of the Go MyAppNet application and of the
`github.com/bnkrr/app-divert` engine it embeds
(version `v0.0.0-20260909144221-08031486e6a9`). The upstream package is
MIT-licensed; its copyright notice is:

```text
Copyright (c) 2026 bnkrr
```

The app-divert MIT license text is included in `licenses/app-divert-MIT.txt`.

## WinDivert

The unmodified official WinDivert 2.2.2-A x64 DLL and signed driver are
embedded in `myappnet.exe` as resources (sources in `binaries/`) and released
next to the executable at runtime, byte-for-byte verified against the
embedded copies. The packaging script verifies the embedded copies against
the official download and checks the Windows driver signature.
WinDivert is used under its LGPLv3 option. The package output includes the
upstream `WinDivert-LICENSE.txt` and `WinDivert-README.txt` notices.

WinDivert source and license:

- <https://github.com/basil00/WinDivert/tree/v2.2.2>
- <https://github.com/basil00/WinDivert/blob/v2.2.2/LICENSE>

## Notes on the C port

The C build uses only the Windows SDK / MSVC runtime: Win32 GUI, Winsock 2,
IP Helper API (`GetExtendedTcpTable`) and the Service Control Manager API.
It does not use Walk, `github.com/lxn/win`, `govaluate`, or
`golang.org/x/sys` from the Go build.
