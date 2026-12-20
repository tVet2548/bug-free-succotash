<!-- coderabbit-ai-generated:v1 -->

# XNU Vestige

Archived kernel boot implementation: D10AP hardware/CPU emulation, XNU loading, VM JNI, snapshot and restore storage, the VM activities and their layouts, and host VM tests. Files moved here retain Git history. The default APK does not build or load these sources.

The historical native CMake entry point is `XNU-Vestige/native/CMakeLists.txt`. Its native support sources still live under `core-vm`; build the legacy Rust sandbox with the explicit `legacy-macho` feature if testing legacy tooling. The Android sources here are reference material and are not connected to a Gradle variant. No archived build is certified by Phase 4.
