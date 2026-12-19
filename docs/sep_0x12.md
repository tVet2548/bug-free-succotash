<!-- coderabbit-ai-generated:v1 -->

# SEP endpoint 0x12 evidence

The observations below describe the mailbox transport. They do not establish the contents or meaning of the request buffer.

| Field | Observation | Evidence |
|---|---|---|
| Endpoint | `0x12` | `ios11-keystore-reply-uart.txt`, unsupported request before timeout |
| Opcode byte | `0x01` | Same UART line; this is the transport byte, not a proven keybag operation |
| Tag | `0x04` | Captured header `0x0064000000010412` recorded in `ios11-keystore-reply.patch`; decoded by existing mailbox code |
| Input length | 100 bytes | Same captured header and mailbox decoder |
| Request body | **UNVERIFIED** | No 100-byte payload appears in the saved UART logs. Eight recorded body captures were not found. |
| Body fields, keybag operations and reply | **UNVERIFIED** | No wire layout or successful response has been established. |

The kernel archive `kernelcache.7z` contains a Mach-O `kernelcache.raw` with SHA-256 `b2f3df0d485690f23e20bc1bd4e08723ae2c595763d485b886ff4a48e33ad60d`. Its strings include `AppleKeyStore: sks timeout strike %d` and `AppleKeyStoreUserClient`. The top-level Mach-O symbol table contains no matching AppleKeyStore, SKS, or keybag symbols. This limited static inspection does not recover a request schema.

Apple's [XNU AppleKeyStoreInterface.h](https://github.com/apple-oss-distributions/xnu/blob/xnu-4570.71.2/iokit/IOKit/AppleKeyStoreInterface.h) defines kernel-facing structures but does not specify this SEP mailbox body or response. [RFC 3394](https://www.rfc-editor.org/rfc/rfc3394) specifies an AES key-wrap algorithm; it does not specify the AppleKeyStore protocol.

Further work needs a private synthetic-VM capture and targeted guest-driver analysis to relate body fields to operations and replies. Treat all inferred layouts as **UNVERIFIED** until independently checked.
