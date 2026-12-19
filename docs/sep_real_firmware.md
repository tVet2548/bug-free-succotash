<!-- coderabbit-ai-generated:v1 -->

# D10AP SEP firmware — iOS 11.4.1 (15G77)

## Phase 1: image identity

Downloaded the default [workflow IPSW](../.github/workflows/prepare-ipsw-cloud.yml). The ZIP's BuildManifest.plist identifies build 15G77 and maps D10AP to `Firmware/all_flash/sep-firmware.d10.RELEASE.im4p`. The member passed ZIP CRC verification (a6196f7d).

- Size: 2,801,807 bytes
- SHA-256: `cb89f835948f1dcb1cec7bd80f64c6d23936fae77ae1549952f2c0ff1f9b3c1e`

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:0ae10a6a756eae3a5caf2e325665a9f90f82c30f942b30ec75beb29c2aadcc0b -->

Offsets below are relative to the named file or payload.

## Phase 2: decryption

pyimg4 0.8.9 reports an encrypted `sepi` payload at IM4P offset 0x19 (2,801,664 bytes). AES-256-CBC with the supplied SEP pair produced ARM vectors at payload +0 (0xea00000a branches to +0x30, followed by self branches), “Built by legion2” at +0x408 and SEPOS at +0x8d158. All subsequent offsets refer to the decrypted payload.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:713e025ed59b835497712d176aee51b3bed3e755c228aaceea0d8bfad4ec93b4 -->

Nine 32-bit Mach-O headers (ce fa ed fe, CPU type 12) have consistent load command totals: 0x1000, 0x8e000, 0xb3000, 0xdb000, 0xf3000, 0xfc000, 0x153000, 0x17b000 and 0x288000.

## Phase 3: AppleKeyStore service

The application descriptor at 0x8d228 points to 0xfc000, VM base 0x8000, name `sks` at 0x8d248. At 0x14f166 the source path identifies AppleKeyStore-565.70.8/sks.c:330. The SKS Thumb code offsets below equal VA + 0xf4000, with the Thumb bit cleared.

The table at 0x151038 has 0x24-byte entries. These are SKS selectors, **not** a mailbox endpoint array. The [AP trace](sep_0x12.md) associates this protocol with 0x12; the static SEP transport registration remains unresolved. The SKS name words at 0xea244 and 0xea250 alone do not prove the endpoint number.

| Selector | Entry | Struct bytes | Codec | Wrapper | Service target |
|---|---|---|---|---|---|
| 1 (AP create) | 0x15105c | 104 | 0xfe636 | 0xfe7f8 | 0x110100 |
| 3 (load unconfirmed) | 0x1510a4 | 96 | 0xfeaac | 0xfec42 | 0x11052e |
| 4 (AP state) | 0x1510c8 | 112 | 0xfecca | 0xfeea6 | 0x10f7da |

### Wire fields

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:753642ec7fd9f0125b1c1057e5c4a49614dce268e35cc56cdd33f02954c8dc1b -->

Little endian. The context reader (0x120344–0x1203c6) consumes u32 N then N bytes padded to four, rejecting rounding overflow and truncation. It copies at most 72. R = 4 + roundUp4(N). The writer reserves 76 (0x1202c0) and emits N=72 (0x12032c). This resolves the size question in [the AP notes](sep_reply_semantics.md).

## Phase 4: emulator comparison

The former checkKeyStoreLayout required N=72. That matches the AP writer but differs from SKS framing. The diagnostic now locates R dynamically and retains the zero-result, exact-length and padding checks. For N=72 the original 100/92/100 byte minima still apply. A length-valid frame is not proof of authentication. The no-reply path remains in place pending the service and context evidence above.

<!-- /coderabbit-ai-generated:v1 -->

- At R: u32 result, zero for the normal request/success paths. Selectors 1 and 4 then encode u64, u32, u32, u32 byte count and padded bytes (0xfe71e/734/74a/766 and 0xfedb2/dc8/dde/dfa). Minimum size R+24. Selector 3 has u64 then counted padded bytes (0xfeb94, 0xfebb0), minimum R+16.
- Successful 1 and 3 replies: u32 at R+4 (0xfe77a, 0xfebc4), total 84. Successful 4: u32 at R+4 and u64 at R+8 (0xfee0e, 0xfee24), total 92. These are logical fields before any context transformation. At 0xfee62 the decoder checks exact consumption.
- Wrappers reject a nonzero result with −13 (0xfe808, 0xfec52, 0xfeeb6). With no external argument, state rejects a zero u64 with −11 (0xfeec4–0xfeecc, 0xfef04). Calls at 0xfe822, 0xfec6c and 0xfeed0 propagate failures from 0x120ae0. These are internal returns; mapping them to mailbox byte 3 is unproven.
- The state codec calls context processing at 0xfed32 and 0xfee44. Encoding updates context +0x14/+0x18 (0x1203f4–0x1203fe); bit 0 at +0x1c selects different processing paths (0x12044c–0x120476). Context processing is distinct from persistent key wrapping. No verified wrapping sequence, missing-bag result or authenticated state transition has been established.

<!-- /coderabbit-ai-generated:v1 -->

<!-- /coderabbit-ai-generated:v1 -->