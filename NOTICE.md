# CardStation.GlobalPlatform — NOTICE

SPDX-License-Identifier: **LGPL-3.0-only**

This library is a C# / .NET port of GlobalPlatform tooling. Because it is a line-by-line
translation of LGPL-3.0 source, the port is a derivative work and is distributed under the
**GNU Lesser General Public License, version 3.0**. The full licence text accompanies this
project as `COPYING.LESSER` (LGPL-3.0) and `COPYING` (GPL-3.0, referenced by the LGPL).

## Upstream sources

| Upstream | License | Ported into |
|---|---|---|
| [martinpaljak/GlobalPlatformPro](https://github.com/martinpaljak/GlobalPlatformPro) — © Martin Paljak | LGPL-3.0-or-later (with gpj portions © 2009 W. Mostowski / F. Kooman) | `GpSession`, `GpCrypto`, `Scp0{1,2,3}Wrapper`, `SecureChannelWrapper`, `PlaintextKeys`, `GpRegistry(Entry)`, `GpKeyInfo`, `GpData`, `Cplc`, `GpCardProfile`, `SecureChannelVersion`, `Privilege(s)`, `GpUtils`, `ApduMode` |
| [martinpaljak/capfile](https://github.com/martinpaljak/capfile) — © 2018 Martin Paljak | MIT | `Aid`, `CapFile`, `CapPackage`, `WellKnownAids` (MIT-licensed; compatible with LGPL distribution) |

Per-file provenance is recorded in each source file's header
(`// Ported from pro.javacard.* — © Martin Paljak, LGPL-3.0-or-later`).

## Clean-room substrate (original OmniAID code)

`CommandApdu`, `ResponseApdu`, `StatusWord`, `ApduTransmit`/`ApduTransport`, the `Tlv/*` BER-TLV
reader/writer, and the `Scp03/` CMAC/KDF primitives were written from the public specifications
(GlobalPlatform Card Spec, ISO 7816, NIST SP 800-38B / SP 800-108, RFC 4493), not translated from
GlobalPlatformPro. They are contributed to this library under the same LGPL-3.0 terms.

## Third-party runtime dependency

- `Dorssel.Security.Cryptography.AesExtra` (MIT) — AES-CMAC primitive.

## Compliance note

The library ships as a **separate, replaceable assembly**. Applications may link against it and
remain proprietary (LGPL §4–5) as long as users can relink with a modified version. If the whole
application is published as a single statically-linked Native-AOT binary, LGPL §4 additionally
requires providing the application in a relinkable form. Keep proprietary applications JIT-compiled
(or ship relinkable object files); this library itself is verified AOT-compatible.
