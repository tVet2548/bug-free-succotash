<!-- coderabbit-ai-generated:v1 -->

# Relict shim Phase 4: default launch

Before Phase 4, Start called `nativeStartD10ApVm` through `NativeVmBridge`. D10AP loaded the kernelcache and device tree, mounted a root filesystem image, and provided emulated hardware and a guest framebuffer. The old launcher, display activity, snapshot UI, JNI bridge, XNU loader, D10AP machine, watchdog and legacy storage/restore helpers and tests now live in [XNU-Vestige](../XNU-Vestige/README.md). Its code does not compile into the default APK.

Start runs the packaged `librelict_guest.so` PIE in an app child process. The linked assembly fixture makes Darwin-style SVC calls for an unsupported selector, a write with an invalid guest address, a valid write, and exit. SIGSYS acknowledges the fixture's known call site on an alternate stack; the fixture calls the Rust shim after signal return. The shim checks guest offsets into synthetic memory and writes to its virtual stdout. The child displays that output only after the expected calls complete. **Test child crash** runs the deliberate-fault mode in another child and reports its result from the surviving app.

The filter isolates the fixture's deliberate trap, not arbitrary binaries. There is no general loader or iOS userland boot in this phase. No kernelcache, device tree, hardware emulator, or disk image is used by Start. The sandbox VFS remains in the Rust shim; Metal-to-GLES, libslirp, and the presenter are preserved in `librelict_support.so` and are not wired to this text-only fixture.

To validate on Android, use **Start** and look for the greeting and PASS, then use **Test child crash** and try **Start** again. Android result logs are limited to the first 15 output lines.
