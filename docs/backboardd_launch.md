<!-- coderabbit-ai-generated:v1 -->

# 15G77 backboardd launch

## Launch request

The iOS 11.4.1 image's `com.apple.backboardd.plist` has `RunAtLoad=true`, `KeepAlive=true`, `UserName=mobile` and `ProgramArguments=[/usr/libexec/backboardd]`. It advertises CARenderServer and the BackBoard HID/display Mach services. The launchd UART messages about job definition and HighPriorityIO do not establish exec.

The first diagnostic boot at ac91538 logged the literal path `/usr/libexec/backboardd` at xpcproxy's syscall 244 trap (PC 0x18222cfa0, LR 0x1822264c0). It appeared at +76.5 s (TTBR0 root 0x80e4bb540), again at +179.9 s (same root, which can be recycled), and at +222.6 s and +268.8 s (roots 0x80e4bad00 and 0x80e4bae80). These are attempts to hand off to backboardd, not evidence of backboardd main. The ELF host probes used the existing guest execution and framebuffer tracing and did not modify guest policy or devices.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:6f68a45671b2a13cae08d04954d84ee1c6bade12d0d898c17fe9924748b0d508 -->

The initial EL0 attribution attempt printed PID 0. Guest kernel translations must be taken from a live EL1 address space, not from the end of the ERET preparation path. An EL1 syscall dispatcher probe and the thread pmap are used for confirmation in the next diagnostic pass.

## Display call ownership

For the first diagnostic boot, independently read the live guest process/thread tables and matched the probe's TTBR0 root to the thread's map and pmap. XNU loads the active map from thread+0x348 and pmap from map+0x48 (0x71ed958–64). It loads the table base from pmap+8 and inserts the ASID from +0x20 before writing TTBR0 (0x71ec678–8c). Comparing roots without the ASID fixes the earlier PID 0 attribution issue.

All 11 observed IOSurfaceCreate calls, +398.3–414.1 s, used root 0x80e4baf80, mediaserverd PID 25. At unslid 0x183fadb64 CoreVideo calls IOSurfaceCreate (0x181fe0cac); all calls returned to 0x183fadb68. These are surface allocations from a media process; no swap was seen. The prior 15-call run lacked roots and cannot be attributed call by call retrospectively.

The two display opens came from MobileGestaltHelper PID 85 (root 0x80e4ba880) and profiled PID 91 (0x80e4bba40). Their GetMainDisplay return addresses were libMobileGestalt 0x181469bec and 0x18146a36c. Both sites refer to MGIOMFBSupport.c (cstring at 0x1814790ab).

<!-- /coderabbit-ai-generated:v1 -->