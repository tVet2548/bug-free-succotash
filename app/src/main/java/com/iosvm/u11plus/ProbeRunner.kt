package com.iosvm.u11plus

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runInterruptible
import java.io.IOException
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit

private fun Process.stopAndWait() {
    if (!isAlive) return
    destroyForcibly()
    if (!waitFor(2, TimeUnit.SECONDS)) {
        throw IOException("Probe did not stop after termination request")
    }
}

internal suspend fun executeProbe(
    command: List<String>,
    crashTest: Boolean
): String = runInterruptible(Dispatchers.IO) {
    val child = ProcessBuilder(command).redirectErrorStream(true).start()
    val lines = mutableListOf<String>()
    val collect = FutureTask {
        child.inputStream.buffered().use { input ->
            val line = StringBuilder()
            while (lines.size < 15) {
                val byte = input.read()
                if (byte == -1) {
                    if (line.isNotEmpty()) lines.add(line.toString())
                    break
                }
                if (byte == 10) {
                    lines.add(line.toString().trimEnd('\r'))
                    line.clear()
                } else if (line.length < 1024) {
                    line.append(byte.toChar())
                }
            }
            // Continue draining without retaining any additional output.
            val buffer = ByteArray(4096)
            while (input.read(buffer) != -1) Unit
        }
    }
    try {
        Thread(collect, "relict-probe-output").apply { isDaemon = true }.start()
        val exited = child.waitFor(8, TimeUnit.SECONDS)
        if (!exited) child.stopAndWait()
        try {
            collect.get(2, TimeUnit.SECONDS)
        } catch (e: java.util.concurrent.ExecutionException) {
            // Some runtimes close the pipe on forced termination. Keep complete lines.
            if (exited || e.cause !is IOException) throw e
        }
        val passed = child.exitValue() == 0 && lines.any { it.startsWith("PASS:") }
        val verdict = when {
            !exited -> "FAIL: probe timed out"
            crashTest && child.exitValue() == 139 &&
                lines.contains("Child entering intentional fault") -> "PASS: child fault isolated"
            passed && !crashTest -> "PASS"
            else -> "FAIL: probe exit ${child.exitValue()}"
        }
        "$verdict\n${lines.joinToString("\n")}"
    } finally {
        collect.cancel(true)
        child.stopAndWait()
    }
}
