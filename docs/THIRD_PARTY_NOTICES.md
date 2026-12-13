## WireGuard egress dependencies

### [BoringTun 0.7.1](https://github.com/cloudflare/boringtun/blob/051c9d47dc9c5cb36e461b7d36dcd673820dc98b/LICENSE.md) (BSD-3-Clause)

```text
Copyright (c) 2019 Cloudflare, Inc. All rights reserved.

Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:

    1. Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.
    2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.
    3. Neither the name of the copyright holder nor the names of its contributors may be used to endorse or promote products derived from this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

### ip_network 0.4.1 and ip_network_table 0.2.0 (BSD-2-Clause)

```text
Copyright (c) 2017, Jakub Onderka
Copyright (c) 2018, Jakub Onderka

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this
   list of conditions and the following disclaimer.
2. Redistributions in binary form must reproduce the above copyright notice,
   this list of conditions and the following disclaimer in the documentation
   and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR
ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

### smoltcp 0.14.0 and managed 0.8.0 (0BSD)

Relay modifies smoltcp's TCP socket and ring buffer for live resizing. See `third_party/smoltcp/window.patch` and the original `LICENSE-0BSD.txt`. The managed library is unchanged.

```text
Copyright (C) smoltcp contributors
Copyright (C) 2017 whitequark@whitequark.org

Permission to use, copy, modify, and/or distribute this software for
any purpose with or without fee is hereby granted.

THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN
AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT
OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
```

### MIT terms for the following components

```text
aead 0.5.2: Copyright (c) 2019 The RustCrypto Project Developers
            Copyright (c) 2019 MobileCoin, LLC
bitflags 1.3.2: Copyright (c) 2014 The Rust Project Developers
chacha20 0.9.1: Copyright (c) 2019-2023 The RustCrypto Project Developers
chacha20poly1305 0.10.1: Copyright (c) 2019 The RustCrypto Project Developers
cipher 0.4.4: Copyright (c) 2016-2020 RustCrypto Developers
defmt 1.2.0, defmt-macros 1.2.0, defmt-parser 1.1.0: Copyright (c) Ferrous Systems
hash32 0.3.1: Copyright (c) 2018 Jorge Aparicio
heapless 0.9.4: Copyright (c) 2017 Jorge Aparicio
hmac 0.12.1: Copyright (c) 2017 Artyom Pavlov
inout 0.1.4: Copyright (c) 2022 The RustCrypto Project Developers
             Copyright (c) 2022 Artyom Pavlov
ip_network_table-deps-treebitmap 0.5.0: Copyright (c) 2016 Hroi Sigurdsson
opaque-debug 0.3.1: Copyright (c) 2018-2024 The RustCrypto Project Developers
poly1305 0.8.0: Copyright (c) 2015-2019 RustCrypto Developers
universal-hash 0.5.1: Copyright (c) 2019-2020 RustCrypto Developers

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.
```

## Patched russh (0.155.0)

Relay bundles [russh 0.65.1](https://crates.io/crates/russh/0.65.1) under Apache-2.0. Copyright 2016 Pierre-Étienne Meunier and other upstream contributors. Relay modified `src/session.rs` to send channel window adjustments earlier without increasing the window. The original crate, modified source, patch and [upstream license](https://github.com/warp-tech/russh/blob/b33092aad1e51c66258a12e8b83fc473a68d9d34/LICENSE.txt) are in `third_party/russh/`.

## Optional Relay SS compatibility client (0.119.0)

A separately named patched client is built from the already bundled sing-box 1.14.4 source and pinned sing-shadowsocks2 revision `a69d1086332b`. The dependency source, original GPL-3.0-or-later license, exact half-close patch and checksums are in `third_party/relay-ss-client/`. `scripts/build_ss_compat_client.py` preserves source and license files in its output. This client is optional; the native Relay SS exit does not load it. See [the compatibility guide](SS_COMPATIBILITY_0.119.0_EN.md).

## Bundled font (0.134.0)

The panel embeds and serves `web/fonts/InterVariable-latin.woff2`: Inter 4.1 variable font from [rsms/inter](https://github.com/rsms/inter/releases/tag/v4.1) (`Inter-4.1.zip` SHA-256 `9883fdd4a49d4fb66bd8177ba6625ef9a64aa45899767dde3d36aa425756b11e`), subset to Latin characters with fontTools `pyftsubset` keeping all layout features and name records. License: SIL Open Font License 1.1, reproduced below and in `web/fonts/OFL.txt`.

```text
Copyright (c) 2016 The Inter Project Authors (https://github.com/rsms/inter)

This Font Software is licensed under the SIL Open Font License, Version 1.1.
This license is copied below, and is also available with a FAQ at:
http://scripts.sil.org/OFL

-----------------------------------------------------------
SIL OPEN FONT LICENSE Version 1.1 - 26 February 2007
-----------------------------------------------------------

PREAMBLE
The goals of the Open Font License (OFL) are to stimulate worldwide
development of collaborative font projects, to support the font creation
efforts of academic and linguistic communities, and to provide a free and
open framework in which fonts may be shared and improved in partnership
with others.

The OFL allows the licensed fonts to be used, studied, modified and
redistributed freely as long as they are not sold by themselves. The
fonts, including any derivative works, can be bundled, embedded,
redistributed and/or sold with any software provided that any reserved
names are not used by derivative works. The fonts and derivatives,
however, cannot be released under any other type of license. The
requirement for fonts to remain under this license does not apply
to any document created using the fonts or their derivatives.

DEFINITIONS
"Font Software" refers to the set of files released by the Copyright
Holder(s) under this license and clearly marked as such. This may
include source files, build scripts and documentation.

"Reserved Font Name" refers to any names specified as such after the
copyright statement(s).

"Original Version" refers to the collection of Font Software components as
distributed by the Copyright Holder(s).

"Modified Version" refers to any derivative made by adding to, deleting,
or substituting -- in part or in whole -- any of the components of the
Original Version, by changing formats or by porting the Font Software to a
new environment.

"Author" refers to any designer, engineer, programmer, technical
writer or other person who contributed to the Font Software.

PERMISSION AND CONDITIONS
Permission is hereby granted, free of charge, to any person obtaining
a copy of the Font Software, to use, study, copy, merge, embed, modify,
redistribute, and sell modified and unmodified copies of the Font
Software, subject to the following conditions:

1) Neither the Font Software nor any of its individual components,
in Original or Modified Versions, may be sold by itself.

2) Original or Modified Versions of the Font Software may be bundled,
redistributed and/or sold with any software, provided that each copy
contains the above copyright notice and this license. These can be
included either as stand-alone text files, human-readable headers or
in the appropriate machine-readable metadata fields within text or
binary files as long as those fields can be easily viewed by the user.

3) No Modified Version of the Font Software may use the Reserved Font
Name(s) unless explicit written permission is granted by the corresponding
Copyright Holder. This restriction only applies to the primary font name as
presented to the users.

4) The name(s) of the Copyright Holder(s) or the Author(s) of the Font
Software shall not be used to promote, endorse or advertise any
Modified Version, except to acknowledge the contribution(s) of the
Copyright Holder(s) and the Author(s) or with their explicit written
permission.

5) The Font Software, modified or unmodified, in part or in whole,
must be distributed entirely under this license, and must not be
distributed under any other license. The requirement for fonts to
remain under this license does not apply to any document created
using the Font Software.

TERMINATION
This license becomes null and void if any of the above conditions are
not met.

DISCLAIMER
THE FONT SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO ANY WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT
OF COPYRIGHT, PATENT, TRADEMARK, OR OTHER RIGHT. IN NO EVENT SHALL THE
COPYRIGHT HOLDER BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY,
INCLUDING ANY GENERAL, SPECIAL, INDIRECT, INCIDENTAL, OR CONSEQUENTIAL
DAMAGES, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
FROM, OUT OF THE USE OR INABILITY TO USE THE FONT SOFTWARE OR FROM
OTHER DEALINGS IN THE FONT SOFTWARE.
```

## Subscription routing data (0.153.0)

The routing templates' category lists in `crates/relay-platform/src/subscription/routing.rs` are Relay's own lists. They draw on these sources:

- [miaomiaowu](https://github.com/iluobei/miaomiaowu) by iluobei, revision `c60e03b`, MIT License (stated in its README): the category names and the idea of built-in presets follow its rule templates. No code was copied from it.
- [v2fly/domain-list-community](https://github.com/v2fly/domain-list-community), MIT License, Copyright (c) 2018-2019 V2Ray: the domain lists were checked against it.
- Mainland China address ranges for sing-box profiles (`crates/relay-platform/src/subscription/china_ips.txt`): APNIC's delegation file [`delegated-apnic-latest`](https://ftp.apnic.net/stats/apnic/delegated-apnic-latest), serial 20261206, merged by `scripts/update_china_ips.py`. APNIC makes the file freely available for download and use.
- Telegram's server address ranges: [core.telegram.org/resources/cidr.txt](https://core.telegram.org/resources/cidr.txt), fetched 2026-12-05.
- Mainland China domains for the Clash profiles of mihomo clients without a bundled geosite.dat (`crates/relay-platform/src/subscription/china_domains.txt`, 0.154.0): derived from v2fly/domain-list-community's `cn` list at commit `3b638b55da25c985a89e9e00fe124030dea87eab` (2026-12-05), MIT License, Copyright (c) 2018-2019 V2Ray, by `scripts/update_china_domains.py`, which keeps its `domain:` rules without `@!cn` and drops the others. The file's header repeats the source and copyright notice.

The MIT License of miaomiaowu and domain-list-community:

```text
Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
