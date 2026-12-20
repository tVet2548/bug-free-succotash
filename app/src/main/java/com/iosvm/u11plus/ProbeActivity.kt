package com.iosvm.u11plus

import android.content.ClipData
import android.content.ClipboardManager
import android.os.Build
import android.os.Bundle
import android.system.Os
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.io.IOException
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit

class ProbeActivity : AppCompatActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        title = "Relict SIGSYS probe"
        val result = TextView(this).apply {
            text = "Run the probe to test SIGSYS in the app's process context."
            setTextIsSelectable(true)
        }
        val copy = Button(this).apply {
            text = "Copy"
            isEnabled = false
            setOnClickListener {
                getSystemService(ClipboardManager::class.java)
                    ?.setPrimaryClip(ClipData.newPlainText("Relict probe", result.text))
            }
        }
        val run = Button(this).apply {
            text = "Run probe"
            setOnClickListener {
                isEnabled = false
                copy.isEnabled = false
                result.text = "Running…"
                lifecycleScope.launch {
                    result.text = withContext(Dispatchers.IO) { runProbe() }
                    copy.isEnabled = true
                    isEnabled = true
                }
            }
        }
        val panel = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            val pad = (16 * resources.displayMetrics.density).toInt()
            setPadding(pad, pad, pad, pad)
            addView(run)
            addView(copy)
            addView(result)
        }
        setContentView(ScrollView(this).apply { addView(panel) })
    }

    private fun runProbe(): String {
        val uname = Os.uname()
        val header = "Android ${Build.VERSION.RELEASE} (SDK ${Build.VERSION.SDK_INT})\n" +
            "Probe ABI: arm64-v8a; device ABIs: ${Build.SUPPORTED_ABIS.joinToString()}\n" +
            "uname: ${uname.sysname} ${uname.release} ${uname.version} ${uname.machine}"
        val executable = File(applicationInfo.nativeLibraryDir, "librelict_probe.so")
        val log = File(filesDir, "relict-probe.log")
        val body = try {
            if (!executable.isFile || !executable.canExecute()) {
                throw IOException("Probe missing or not executable: ${executable.absolutePath}")
            }
            val child = ProcessBuilder(executable.absolutePath).redirectErrorStream(true).start()
            val collect = FutureTask {
                child.inputStream.buffered().use { input ->
                    val lines = mutableListOf<String>()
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
                    lines
                }
            }
            Thread(collect, "relict-probe-output").apply { isDaemon = true }.start()
            try {
                val exited = child.waitFor(8, TimeUnit.SECONDS)
                if (!exited) child.destroyForcibly()
                val lines = collect.get(2, TimeUnit.SECONDS)
                val passed = exited && child.exitValue() == 0 && lines.any { it.startsWith("PASS:") }
                val verdict = when {
                    passed -> "PASS"
                    !exited -> "FAIL: probe timed out"
                    else -> "FAIL: probe exit ${child.exitValue()}"
                }
                "$verdict\n${lines.joinToString("\n")}"
            } finally {
                if (child.isAlive) child.destroyForcibly()
                collect.cancel(true)
            }
        } catch (e: Exception) {
            "FAIL: ${e.message ?: e.javaClass.simpleName}"
        }
        val report = "$header\n$body"
        return try {
            log.writeText(report + "\n")
            "$report\nSaved: ${log.absolutePath}"
        } catch (e: IOException) {
            "$report\nCannot save ${log.absolutePath}: ${e.message}"
        }
    }
}
