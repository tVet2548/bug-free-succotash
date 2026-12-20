<!-- coderabbit-ai-generated:v1 -->

# 15G77 launch jobs and display inputs

Run these checks against a private, read-only System tree. They do not start any daemon. Keep the IPSW, System files and cache metadata outside the repository and APK.

```sh
python3 tools/relict-firmware-preflight.py "$ROOT" --ipsw "$IPSW" --jobs --recursive
bundle="$ROOT/System/Library/CoreServices/SpringBoard.app"
python3 tools/verify-macho-signature.py "$bundle/SpringBoard" \
  --info-plist "$bundle/Info.plist" --code-resources "$bundle/_CodeSignature/CodeResources"
python3 tools/verify-macho-signature.py "$ROOT/usr/libexec/backboardd"
python3 tools/verify-macho-signature.py "$ROOT/sbin/launchd"
```

The inventory checks the two individual files under `System/Library/LaunchDaemons` against iPhone9,1 build 15G77. Both jobs request mobile, RunAtLoad and KeepAlive. A service declaration does not establish a port or prove that the owner checked in.

| Executable | Direct cache imports | MachServices declared | SHA-256 code pages |
| --- | ---: | ---: | ---: |
| launchd | 2/2 | — | 79 |
| backboardd | 32/32 | 20 | 191 |
| SpringBoard | 151/151 | 34 | 2,775 |

All three verifications returned 1 after matching the pages and sealed slots: no CMS signer. The resource slot covers the manifest bytes only. Matching the System DMG against the same archive's BuildManifest also leaves the [independent authentication requirement](relict-launchd-plan.md) open.

## ARM64 Linux diagnostic

Use the [launchd harness](relict-launchd-probe-validation.md) with the additional binaries in the initramfs. In separate children, after the launchd probe exits, invoke:

```sh
/probe /. --map-backboardd
/probe /. --map-springboard
```

Log each raw wait status as `QEMU init: /. probe wait status=%#x`. The distinct root spelling identifies the two mapping runs in the serial log. Run `python3 tools/test-relict-launchd-trace.py --jobs TRACE` on the host. It requires the dyld stop before libSystem, the two LC_MAIN addresses, the argv and apple paths, and both zero wait statuses. Neither mapping command enters dyld. Their address spaces are independent.

## Display handoff

The GLES presenter accepts completed 750 × 1334 BGRA8 frames. On the EGL thread, begin a stream after initialization and give its token to the producer. Submit only after the producer fence completes, while the source mapping is readable. The mailbox copies rows into owned RGBA storage and replaces any pending frame. Present the latest frame on the EGL thread. Shutdown invalidates the token; join producers before destroying the presenter.

The mailbox tests use synthetic buffers. A real producer still requires authenticated process startup, Mach service registration, surface ownership and synchronization, followed by display and touch testing on the HTC. The current APK does not display SpringBoard.
