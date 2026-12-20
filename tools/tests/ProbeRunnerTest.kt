// Linux host only. Compile alongside ProbeRunner.kt with kotlinx-coroutines-core.
package com.iosvm.u11plus

import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import java.nio.file.Files

fun main() = runBlocking {
    suspend fun start() {
        val result = executeProbe(listOf("/bin/echo", "PASS: startup"), false)
        check(result == "PASS\nPASS: startup") { result }
    }
    start()
    val fault = executeProbe(
        listOf("/bin/sh", "-c", "ulimit -c 0; echo 'Child entering intentional fault' >&2; kill -SEGV \$\$"),
        true
    )
    check(fault.startsWith("PASS: child fault isolated\n")) { fault }
    start()

    val pidFile = Files.createTempFile("relict-probe", ".pid")
    try {
        val job = launch {
            executeProbe(listOf("/bin/sh", "-c", "echo \$\$ > \"\$1\"; exec sleep 30", "probe", pidFile.toString()), false)
            error("cancelled child returned a verdict")
        }
        withTimeout(4_000) {
            while (Files.readString(pidFile).trim().toLongOrNull() == null) delay(10)
            val pid = Files.readString(pidFile).trim().toLong()
            check(ProcessHandle.of(pid).orElseThrow().isAlive)
            job.cancelAndJoin()
            check(!ProcessHandle.of(pid).map { it.isAlive }.orElse(false)) { "cancelled child survived" }
        }
        start()
    } finally {
        Files.deleteIfExists(pidFile)
    }
    val timeout = executeProbe(listOf("/bin/sh", "-c", "echo waiting; exec sleep 30"), false)
    check(timeout == "FAIL: probe timed out\nwaiting") { timeout }
    start()
    println("PASS: child crash, interruptible cancellation, timeout, immediate restart")
}
