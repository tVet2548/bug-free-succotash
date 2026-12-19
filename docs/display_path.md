<!-- coderabbit-ai-generated:v1 -->

# D10AP display path and verification

The VM has a display path. `D10ApMachine::maybeDetectDisp0SurfaceLocked` accepts a guest RAM address backed by the IOMFB/disp0 register model, updates `fbOffset_`, and logs `[IOMFB_DISP0] Active FB surface updated` to metal2gles.log. It uses a register heuristic. `copyGuestFramebuffer` reads that active surface and converts guest BGRA to RGBA. `nativePresentVmFrame` passes the buffer to `Metal2GlesPresenter::presentLinearFramebuffer`, which uploads the texture and calls `eglSwapBuffers`. These are the implemented memory, scanout selection and Android presentation paths; they do not establish a complete guest GPU model.

The previous 415-second native run hit a SpringBoard entry probe but finished with guestFbWrites=501680, also seen during early boot. No sampled image or presentation count was recorded then. The write count includes early kernel framebuffer activity; it does not count rendered frames. The Android swap count is not applicable to the headless native runner.

The diagnostic runner for this phase calls the public framebuffer copy method every 15 seconds and saves 750×1334 RGBA captures. It records guest writes, display sleep and presentation counts. Logs are compared with the SpringBoard entry timestamp. The baseline 120 s image has two colors with 1,000,372 of 1,000,500 pixels black; all samples through 120 s match. This is an early framebuffer baseline, not evidence of a SpringBoard frame.