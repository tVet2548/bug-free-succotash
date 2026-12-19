<!-- coderabbit-ai-generated:v1 -->

# D10AP display path and verification

The VM has a display path. `D10ApMachine::maybeDetectDisp0SurfaceLocked` accepts a guest RAM address backed by the IOMFB/disp0 register model, updates `fbOffset_`, and logs `[IOMFB_DISP0] Active FB surface updated` to metal2gles.log. It uses a register heuristic. `copyGuestFramebuffer` reads that active surface and converts guest BGRA to RGBA. `nativePresentVmFrame` passes the buffer to `Metal2GlesPresenter::presentLinearFramebuffer`, which uploads the texture and calls `eglSwapBuffers`. These are the implemented memory, scanout selection and Android presentation paths; they do not establish a complete guest GPU model.

The previous 415-second native run hit a SpringBoard entry probe but finished with guestFbWrites=501680, also seen during early boot. No sampled image or presentation count was recorded then. The write count includes early kernel framebuffer activity; it does not count rendered frames. The Android swap count is not applicable to the headless native runner.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:0d735ef93e21f88600ebe9d8ad59f93a8bf8951cf6b2b4e56e1c91d996e814cb -->

The diagnostic runner for this phase calls the public framebuffer copy method every 15 seconds and saves 750×1334 RGBA captures. It records guest writes, display sleep and presentation counts. Logs are compared with the SpringBoard entry timestamp. The baseline 120 s image has two colors with 1,000,372 of 1,000,500 pixels black; all samples through 120 s match. This is an early framebuffer baseline, not evidence of a SpringBoard frame.

On the extended boot of the selector implementation, SpringBoard reached its entry probe at +273 s, and selector 0x2a was answered at +396 s. All 31 captures (15 s through 465 s) had SHA-256 `13ccf0a78b240d0c930ab767c6ca33a0451183af596ec0362aca889ff27c74c2`. Their only nonblack pixels formed an 8×16 white rectangle at (0,0). The guest write counter stayed at 501680 with no disp0 surface change. This confirms no new sampled image, including after the reply. The native verifier's Part R passed its synthetic disp0 surface, stride conversion and vblank test. Android presentation was not exercised.

<!-- /coderabbit-ai-generated:v1 -->