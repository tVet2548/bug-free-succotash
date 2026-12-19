<!-- coderabbit-ai-generated:v1 -->

# D10AP display path and verification

The VM has a display path. `D10ApMachine::maybeDetectDisp0SurfaceLocked` accepts a guest RAM address backed by the IOMFB/disp0 register model, updates `fbOffset_`, and logs `[IOMFB_DISP0] Active FB surface updated` to metal2gles.log. It uses a register heuristic. `copyGuestFramebuffer` reads that active surface and converts guest BGRA to RGBA. `nativePresentVmFrame` passes the buffer to `Metal2GlesPresenter::presentLinearFramebuffer`, which uploads the texture and calls `eglSwapBuffers`. These are the implemented memory, scanout selection and Android presentation paths; they do not establish a complete guest GPU model.

The previous 415-second native run hit a SpringBoard entry probe but finished with guestFbWrites=501680, also seen during early boot. No sampled image or presentation count was recorded then. The write count includes early kernel framebuffer activity; it does not count rendered frames. The Android swap count is not applicable to the headless native runner.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:0d735ef93e21f88600ebe9d8ad59f93a8bf8951cf6b2b4e56e1c91d996e814cb -->

The diagnostic runner for this phase calls the public framebuffer copy method every 15 seconds and saves 750×1334 RGBA captures. It records guest writes, display sleep and presentation counts. Logs are compared with the SpringBoard entry timestamp. The baseline 120 s image has two colors with 1,000,372 of 1,000,500 pixels black; all samples through 120 s match. This is an early framebuffer baseline, not evidence of a SpringBoard frame.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:d13ddda220d36da6da34112842c431dd256fa89f6a1c495edd69b2d3d7b4f12a -->

On the extended boot of the selector implementation, SpringBoard reached its entry probe at +273 s, and selector 0x2a was answered at +396 s. All 31 captures (15 s through 465 s) had SHA-256 `13ccf0a78b240d0c930ab767c6ca33a0451183af596ec0362aca889ff27c74c2`. Their only nonblack pixels formed an 8×16 white rectangle at (0,0). The guest write counter stayed at 501680 with no disp0 surface change. This confirms no new sampled image, including after the reply. The native verifier's Part R passed its synthetic disp0 surface, stride conversion and vblank test. Android presentation was not exercised.

## Backboard and display contract (15G77)

The guest /usr/libexec/backboardd Mach-O LC_MAIN entry is +0x73bc. The launch plist names that path; the service definition is not execution evidence. The native probe matches the 32 entry bytes (first words 0x6db923e9, 0xa9016ffc) at 16 KiB page offset 0x33bc within the executable VA range. It follows the resulting TTBR0, recording syscall PCs, return addresses and Mach message IDs, without message bodies. A separate SpringBoard LC_MAIN probe is the control.

Dyld cache symbols (before slide): IOSurfaceCreate 0x181fe0cac; IOMobileFramebufferOpen 0x183efe2b0, GetMainDisplay 0x183f01784, SwapBegin 0x183efd33c, SwapSetLayer 0x183efd15c, SwapEnd 0x183efd358. The second boot identified mach_msg_trap at 0x18377bde0 (unslid 0x18095bde0). These are entry probes, not evidence of successful calls. They do not cover private calls in other processes.

The guest logs IOMobileFramebuffer::start, AppleMobileADBE0 and AGXk startup. The host models disp0 MMIO, a 16 ms event source (runNetworkPollLoop, mask 0x1028, status 0x102c, events 0x9) and linear scanout. maybeDetectDisp0SurfaceLocked requires page alignment and contiguous physical backing across a translated IOVA. The GPU Fender register handling in paravirt_stubs.cpp is not an AGX command processor. The host does not directly implement the IOSurface / IOMFB user client API: the guest drivers must translate those operations to supported devices. The JNI callback in jni_bridge.cpp counts host presentations, so zero in a native run is not a guest swap count. No evidence yet warrants a new GPU model.

At +340 s SpringBoard entered main; no backboardd entry matched by +475 s. At +470 s PID 98 com.apple.datami reached SKS 11, followed by AppleEffaceableStorage 0x657c930, then AP 0x6957d60 with w0=0xe00002e5 and the same panic as the first run. Both sets of 31 samples matched the baseline. This is a proven guest halt but not proof it caused the earlier absence of backboardd. See [locker evidence](sep_real_firmware.md).

<!-- /coderabbit-ai-generated:v1 -->

<!-- /coderabbit-ai-generated:v1 -->