<!-- coderabbit-ai-generated:v1 -->

# Relict: 15G77 launchd to interactive SpringBoard

Target: iPhone9,1 (D10AP), iOS 11.4.1 on Android 9 ARM64. Keep XNU-Vestige archived. The [reference design](https://github.com/tiann/iDroid/blob/60710777dd401b5d7846961d7ba6aebc6b7b0851/docs/architecture.md) separates guest processes, Darwin services and Android devices. Its [firmware target](https://github.com/tiann/iDroid/blob/60710777dd401b5d7846961d7ba6aebc6b7b0851/README.md) is different. Use 15G77 structures, actual traces and independent implementations. No vendor firmware in Git or CI.

## Reproduce the first gate on Linux

Use a prepared, read-only local System tree. ROOT is the directory containing sbin, usr and System. IPSW is the matching local restore archive.

```sh
python3 tools/relict-firmware-preflight.py "$ROOT" --ipsw "$IPSW" --imports
cc -std=c11 -Wall -Wextra -Werror -O2 tools/relict-dyld-probe.c -o /tmp/relict-map-launchd
/tmp/relict-map-launchd "$ROOT" --map-launchd
```

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:976df7317f3cf35fd03bbd801ff1aa20c7eddf7290a2bb2438ee172433b609fd -->

Measured: 2/2 launchd and 151/151 SpringBoard direct imports match cache paths. The inventory reads [dyld 551 image records](https://github.com/apple-oss-distributions/dyld/blob/ca18cbd50ff50b10eb6e87bb74885ffddcfdb80c/launch-cache/dyld_cache_format.h#L33-L73). Required misses fail this cache-only check; weak misses are reported. Use `--recursive` for transitive checks. The mapper staged three segments each for launchd and dyld and three inactive cache mappings. It builds argv and apple vectors for /sbin/launchd and returns before entering guest code. CI uses artificial parser inputs only for these checks.

With `--recursive`, the inventory translates each unslid address through its cache mapping, checks the embedded ARM64 dylib and install name, and visits each address once. It follows [dyld 551 startup dependency types](https://github.com/apple-oss-distributions/dyld/blob/ca18cbd50ff50b10eb6e87bb74885ffddcfdb80c/src/ImageLoaderMachO.cpp#L1465-L1484) by exact cache path. On 15G77, launchd reached 38 distinct cached images (350 edges between cached libraries), and SpringBoard reached 569 (6,830 edges). These counts exclude the executables' own direct edges. This does not expand rpaths, resolve symbols or load libraries at runtime.

The map-only check validated launchd's LC_MAIN entry at 0x10000e824 inside file-backed executable bytes. It did not transfer control there.

<!-- /coderabbit-ai-generated:v1 -->

## Critical path and exit criteria

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:c34c7dbe5238f256405a9c75d3fb1aec3c121064696c582e91b33d4d1d0594f0 -->

1. **Process identity and authentication.** Keep the unsigned trace fixture and real launchd separate. Establish an independently authenticated provenance chain for the System inventory and executable, validate covered pages and sealed metadata, and bind verified image identity to the mapped bytes for the life of the process. Reject replacements, invalid metadata and mismatched builds. Record the actual process signing state, independently of the loader. [XNU status semantics](https://github.com/apple-oss-distributions/xnu/blob/xnu-4570.71.2/bsd/kern/kern_proc.c#L1998-L2013) require separate platform and enforcement evidence. Local manifest matches alone do not supply it. The linked diagnostic fixture receives EPERM for csops and reaches the libSystem initializer boundary. Launchd stays map-only.

   Check the local D10AP cache with `python3 tools/relict-cache-integrity.py "$ROOT/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64"`. Exit 0 means only that the mapped bytes are covered and CodeDirectory hashes match. The measured 15G77 cache has 269,036 sealed 4 KiB pages, an ad hoc signature and no CMS signer. The reported CDHash identifies the directory; it is not an independent trust anchor. [Apple's loader](https://github.com/apple-oss-distributions/dyld/blob/ca18cbd50ff50b10eb6e87bb74885ffddcfdb80c/dyld3/SharedCacheRuntime.cpp#L304-L322) also requires signature registration.

   On Linux ARM64 run the compiled probe with `--check-filter` without firmware. It checks the production child filter intercepts both SVC forms in separate guarded test mappings. The filter covers all syscall sites, but the current decoder accepts only dyld text. Neither this test nor the offline hash check authorizes cache execution.

<!-- /coderabbit-ai-generated:v1 -->
2. **Dyld runtime.** After authorization, create PID 1 with bounded stack, isolated descriptor table, guest memory ranges and signal state. Compare [process startup](https://github.com/tiann/iDroid/blob/60710777dd401b5d7846961d7ba6aebc6b7b0851/kernel/proc.cpp) and [loader responsibilities](https://github.com/tiann/iDroid/blob/60710777dd401b5d7846961d7ba6aebc6b7b0851/kernel/loader.cpp). Validate the actual cache slide metadata, permissions and image addresses before activation. Record trap number, PC, arguments and result; prove resume by observing the next instruction or event. Require an observed launchd entry, not just a library path match.
3. **Services.** Move verified operations from the Linux diagnostic harness into relict-shim behind its transport boundary. Model per-task rights, bounded Mach message queues, send-once replies, dead names, timeouts and cancellation. Start with a two-task request/reply and teardown test. Decode only observed 15G77 MIG requests. Compare [IPC](https://github.com/tiann/iDroid/blob/60710777dd401b5d7846961d7ba6aebc6b7b0851/kernel/ipc.cpp) and [event queues](https://github.com/tiann/iDroid/blob/60710777dd401b5d7846961d7ba6aebc6b7b0851/kernel/kevent.cpp). Then implement service registration, vnode/descriptor readiness and child lifecycle. Require a real launchd job starting, registering and restarting after a fault; never substitute a placeholder daemon.
4. **Android integration.** Supervise an isolated ARM64 child from the APK, using read-only System and separate writable Data via the sandbox VFS. Require trap coverage for every guest executable range, bounded copies, filter installation before entry, and clean restart after child death. Keep diagnostics separate from normal Start until the same launchd trace passes under app policy.

## Parallel device work after host contracts

- **Display and touch:** connect an observed IOSurface producer to a bounded queue of owned buffers. Validate dimensions, stride, format and fences before the existing GLES presenter. Test padded BGRA, surface loss, rotation, stale frames and touch coordinates. Measure frame times and memory on HTC before tuning Metal translation. [Reference graphics boundary](https://github.com/tiann/iDroid/blob/60710777dd401b5d7846961d7ba6aebc6b7b0851/gpu/README.md).
- **Networking:** add guest socket descriptors, Darwin error mapping and readiness. Exercise loopback TCP/UDP, cancellation, DNS and HTTPS over Android's active network. Test loss, reconnect and VPN changes; Wi-Fi association and interface reporting require separate checks. The archived NIC is not a socket provider. [Reference tests](https://github.com/tiann/iDroid/blob/60710777dd401b5d7846961d7ba6aebc6b7b0851/tests/guest/network.c).
- **Audio:** identify real guest PCM format and timing, negotiate with AudioTrackOutput, bound queued frames, handle partial writes and release on child exit. Verify stereo order, underruns and restart before claiming guest playback.
- **Release gate:** log each daemon dependency until real SpringBoard displays and responds to touch. Repeat cold start and child recovery, verify DNS/HTTPS and audible guest playback on hardware, and retain APK alignment checks. Keep host, ARM64 Linux and phone results separate.
