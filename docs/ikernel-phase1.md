<!-- coderabbit-ai-generated:v1 -->

# ikernel Phase 1

The Rust core handles normalized Darwin calls through `Dispatcher`. Interception adapters own register decoding, ABI writeback and transport. The core models a single process and thread, synthetic stdin/stdout/stderr and Mach port names. The in-memory filesystem uses the lexical `core-sandbox` VFS resolver and treats all file contents as synthetic. Unsupported call numbers enter a bounded log. Open supports access mode, create and truncate; mappings support only anonymous private read/write allocations and unmapping ranges entirely within one mapping. These are Phase 1 semantics for testing, not full Darwin behavior.

## Android probe

The CI artifact `ikernel-arm64-android` includes the Android arm64 executable `ikernel-probe`. From a computer with a phone authorized for regular USB debugging, run:

```sh
adb push ikernel-probe /data/local/tmp/ikernel-probe
adb shell chmod 700 /data/local/tmp/ikernel-probe
adb shell /data/local/tmp/ikernel-probe
```

Share both output lines (Android/SDK/kernel and PASS/FAIL). The test installs a filter only in the probe and traps a single harmless `getpid` call. A PASS verifies SIGSYS context and resume in the launching process's policy (ADB shell in this example). It does not verify an APK sandbox or general iOS syscall interception. No root or security policy changes are required.
