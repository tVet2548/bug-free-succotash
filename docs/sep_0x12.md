<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:57093bdc56d52dacbff23ef181e08843b817a2b36c4c46dacde89f99af145440 -->

# SEP endpoint 0x12 evidence (D10AP, iOS 11.4.1 / 15G77)

A headless boot of the official 15G77 restore image, using the repository's opt-in SEP firmware overlay, reproduced the mailbox word `0x0064000000010412`. The guest did not reach SpringBoard in 105 seconds. The bundled kernel archive and the kernel extracted from the restore image both have SHA-256 `b2f3df0d485690f23e20bc1bd4e08723ae2c595763d485b886ff4a48e33ad60d`.

## Request

| Bytes | Meaning | Captured value |
|---|---|---|
| 0 | Endpoint | `0x12` |
| 1, bits 0–6 | SKS operation selector, in the mailbox tag byte | `0x04` |
| 1, bit 7 | Reply flag, clear for requests | 0 |
| 2 | Transaction sequence, in the mailbox opcode byte | `0x01` |
| 3–5 | Cleared by the AP request encoder | 0 |
| 6–7 | Input transfer length, little endian | 100 |

The guest driver at `0xfffffff0069567ac` looks up the codec by selector before constructing this header. The create-keybag path at `0xfffffff006959708` calls the wrapper at `0xfffffff00695d68c`, which selects `0x01` in byte 1. The captured request instead selects the state codec at `0xfffffff0069629e4`; its wrapper is at `0xfffffff00695d938`. For example, the volume keybag mapping path calls this wrapper indirectly and uses its returned flags to notify the guest whether the volume is locked.

The selector `0x04` codec writes a little-endian 32-bit context size of 72, then the context, a zero 32-bit result word, one 64-bit argument, two 32-bit arguments, and a 32-bit byte count followed by the optional data rounded up to a multiple of four bytes. The captured body matched this layout and had no trailing data. The VM logs only the result of structural validation; it does not log the context or any arguments.

## Reply and remaining evidence

The AP reply path at `0xfffffff006956a70` checks the reply flag and sequence. Byte 3 is a signed status. For a zero status, the little-endian words at bytes 4–5 and 6–7 select the offset and length in the registered output buffer. Selector `0x04` then decodes a context, a result word, and on success a 32-bit result field and a 64-bit result field. These observations describe what the AP checks; they do not establish what state the SEP must maintain or which values a real SEP returns in each case.

Apple's [XNU AppleKeyStoreInterface.h](https://github.com/apple-oss-distributions/xnu/blob/xnu-4570.71.2/iokit/IOKit/AppleKeyStoreInterface.h) defines kernel-facing structures. [QEMU's SEP protocol header](https://github.com/TrungNguyen1909/qemu-t8030/blob/fd4b0f790903044d90b8a35fcf03758401252063/include/hw/arm/apple_sep_protocol.h) corroborates the endpoint number and mailbox envelope; [the implementation](https://github.com/TrungNguyen1909/qemu-t8030/blob/fd4b0f790903044d90b8a35fcf03758401252063/hw/arm/apple_sep.c) only registers the control service. [RFC 3394](https://www.rfc-editor.org/rfc/rfc3394) specifies key wrapping, with no AppleKeyStore keybag schema.

The emulator still queues no reply for unsupported SKS operations. Implementing storage initialization requires a reference trace or equivalent SEP-side evidence for keybag state, create and load, including success and error cases. The existing virtual key helper alone does not supply those semantics.


<!-- /coderabbit-ai-generated:v1 -->
