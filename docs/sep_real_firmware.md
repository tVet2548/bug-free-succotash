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

Nine 32-bit Mach-O headers (ce fa ed fe, CPU type 12) have consistent load command totals: 0x1000, 0x8e000, 0xb3000, 0xdb000, 0xf3000, 0xfc000, 0x153000, 0x17b000 and 0x288000.

<!-- /coderabbit-ai-generated:v1 -->