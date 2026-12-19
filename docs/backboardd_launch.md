<!-- coderabbit-ai-generated:v1 -->

# 15G77 backboardd launch

## Launch request

The iOS 11.4.1 image's `com.apple.backboardd.plist` has `RunAtLoad=true`, `KeepAlive=true`, `UserName=mobile` and `ProgramArguments=[/usr/libexec/backboardd]`. It advertises CARenderServer and the BackBoard HID/display Mach services. The launchd UART messages about job definition and HighPriorityIO do not establish exec.

The first diagnostic boot at ac91538 logged the literal path `/usr/libexec/backboardd` at xpcproxy's syscall 244 trap (PC 0x18222cfa0, LR 0x1822264c0). It appeared at +76.5 s (TTBR0 root 0x80e4bb540), again at +179.9 s (same root, which can be recycled), and at +222.6 s and +268.8 s (roots 0x80e4bad00 and 0x80e4bae80). These are attempts to hand off to backboardd, not evidence of backboardd main. The ELF host probes used the existing guest execution and framebuffer tracing and did not modify guest policy or devices.

The initial EL0 attribution attempt printed PID 0. Guest kernel translations must be taken from a live EL1 address space, not from the end of the ERET preparation path. An EL1 syscall dispatcher probe and the thread pmap are used for confirmation in the next diagnostic pass.