package ru.eloneal.remote.host

import android.content.Context
import org.json.JSONObject
import java.io.IOException
import java.io.FileInputStream
import java.io.FileOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.ArrayDeque

/**
 * Android Host implementation of the existing Windows ERF1 E2E file channel.
 * No new Relay/Authority endpoints or changes to the Operator are necessary.
 * The file channel is separate from media, input and clipboard.
 *
 * The Windows Viewer is the scheduler: it sends MANAGER_COMMAND, UPLOAD,
 * or POLL. The Host may offer a requested download only in response to POLL.
 * One file transfer is completed before processing another command.
 */
internal class HostFileProtocol(
    private val context: Context,
    private val channel: HostE2eServer,
    private val requestId: String,
    private val live: () -> Boolean,
    private val files: HostAndroidFiles?,
) {
    companion object {
        private val MAGIC = byteArrayOf(69, 82, 70, 49) // ERF1
        private const val MAX_CHUNK = 32 * 1024
        private const val MAX_PACKET = MAX_CHUNK + 512
        private const val WINDOW_BYTES = 1024 * 1024
        private const val MAX_MANAGER = 28 * 1024
        private const val MAX_FILE = 16L * 1024 * 1024 * 1024
        private const val POLL = 1
        private const val IDLE = 2
        private const val OFFER = 3
        private const val ACCEPT = 4
        private const val REJECT = 5
        private const val DATA = 6
        private const val DONE = 7
        private const val ACK = 8
        private const val CANCEL = 9
        private const val MANAGER_COMMAND = 10
        private const val MANAGER_RESULT = 11
        private const val MANAGER_UPLOAD = 12
        private const val MANAGER_DOWNLOAD = 13
    }

    private data class Packet(val kind: Int, val id: Long, val payload: ByteArray = byteArrayOf())
    private data class PendingDownload(val serial: Long, val file: HostAndroidFiles.FileSource)

    private val downloads = ArrayDeque<PendingDownload>()
    private var nextId = 0L

    init {
        require(channel.kind == HostProductDataTransport.Kind.FILES)
        require(requestId.matches(Regex("[0-9a-f]{64}")))
    }

    private fun authorized(): Boolean =
        live() && HostSessionGate.permits(requestId)

    private fun requireLive() {
        if (!authorized()) throw IOException("Android file consent or E2E session ended")
    }

    private fun readBytes(count: Int): ByteArray {
        require(count in 0..MAX_PACKET)
        val out = ByteArray(count)
        var at = 0
        while (at < count) {
            requireLive()
            val block = channel.readProtected(minOf(16 * 1024, count - at))
            block.copyInto(out, at)
            at += block.size
        }
        return out
    }

    private fun valid(packet: Packet): Boolean {
        val n = packet.payload.size
        val kind = packet.kind
        val manager = kind in MANAGER_COMMAND..MANAGER_DOWNLOAD
        return kind in POLL..MANAGER_DOWNLOAD && n <= MAX_PACKET &&
            (if (kind == POLL || kind == IDLE) packet.id == 0L else packet.id > 0L) &&
            (kind == DATA || kind == OFFER || manager || n == 0) &&
            (kind != DATA || n in 1..MAX_CHUNK) &&
            (kind != OFFER || n in 11..250) &&
            (!manager || n in 1..MAX_MANAGER)
    }

    private fun readPacket(): Packet {
        requireLive()
        val h = readBytes(17)
        if (!h.copyOfRange(0, 4).contentEquals(MAGIC))
            throw IOException("Invalid E2E file packet magic")
        val b = ByteBuffer.wrap(h).order(ByteOrder.BIG_ENDIAN)
        b.position(4)
        val kind = b.get().toInt() and 0xff
        val id = b.long
        val length = b.int
        if (length < 0 || length > MAX_PACKET) throw IOException("Oversized E2E file packet")
        val packet = Packet(kind, id, readBytes(length))
        if (!valid(packet)) throw IOException("Invalid E2E file packet fields")
        return packet
    }

    private fun send(packet: Packet) {
        requireLive()
        if (!valid(packet)) throw IOException("Refusing invalid E2E file packet")
        val h = ByteBuffer.allocate(17).order(ByteOrder.BIG_ENDIAN)
            .put(MAGIC).put(packet.kind.toByte()).putLong(packet.id)
            .putInt(packet.payload.size).array()
        channel.sendProtectedFile(h)
        if (packet.payload.isNotEmpty()) channel.sendProtectedFile(packet.payload)
    }

    private fun json(packet: Packet): JSONObject {
        if (packet.payload.size > MAX_MANAGER) throw IOException("Oversized manager command")
        return JSONObject(String(packet.payload, Charsets.UTF_8))
    }

    fun run() {
        while (authorized()) {
            val p = readPacket()
            when (p.kind) {
                POLL -> poll()
                MANAGER_COMMAND -> command(p)
                MANAGER_UPLOAD -> upload(p)
                OFFER -> send(Packet(REJECT, p.id)) // Only manager-selected transfers
                else -> throw IOException("Unexpected Android file channel command")
            }
        }
        throw IOException("Android file channel ended")
    }

    private fun command(packet: Packet) {
        val response = try {
            val fs = files ?: throw IOException(
                "На Android не разрешён файловый менеджер. Выбери папку и включи доступ при подключении",
            )
            val c = json(packet)
            val operation = c.optString("op")
            val path = c.optString("path")
            val result = when (operation) {
                "list" -> fs.list(path, c.optInt("offset", 0).coerceIn(0, 1_000_000))
                "mkdir", "rename", "remove" -> fs.edit(
                    operation, path, if (c.has("new_name") && !c.isNull("new_name"))
                        c.getString("new_name") else null,
                )
                "download" -> {
                    if (downloads.size >= 16) throw IOException("Очередь загрузок заполнена")
                    val source = fs.source(path)
                    if (downloads.any { it.serial == packet.id })
                        throw IOException("Повторный запрос загрузки")
                    downloads.addLast(PendingDownload(packet.id, source))
                    JSONObject().put("scheduled", true)
                }
                else -> throw IOException("Неизвестная команда файлового менеджера")
            }
            JSONObject().put("ok", true).put("data", result)
        } catch (e: Exception) {
            JSONObject().put("ok", false).put("error",
                (e.message ?: "Android отказал в доступе к файлу").take(320))
        }
        val payload = response.toString().toByteArray(Charsets.UTF_8)
        val bounded = if (payload.size <= MAX_MANAGER) payload else
            JSONObject().put("ok", false)
                .put("error", "Слишком большой ответ каталога")
                .toString().toByteArray(Charsets.UTF_8)
        send(Packet(MANAGER_RESULT, packet.id, bounded))
    }

    private fun poll() {
        val next = if (downloads.isEmpty()) null else downloads.removeFirst()
        if (next == null) {
            send(Packet(IDLE, 0))
            return
        }
        download(next)
    }

    private fun download(work: PendingDownload) {
        val f = work.file
        if (!HostAndroidFiles.validName(f.name) || f.size !in 0..MAX_FILE)
            throw IOException("Файл Android не поддерживается файловым менеджером Windows")
        val payload = JSONObject().put("name", f.name).put("size", f.size)
            .put("serial", work.serial).toString().toByteArray(Charsets.UTF_8)
        nextId++
        if (nextId <= 0) throw IOException("File ID exhausted")
        val id = nextId
        send(Packet(MANAGER_DOWNLOAD, id, payload))
        val response = readPacket()
        if (response.id != id || response.kind !in listOf(ACCEPT, REJECT))
            throw IOException("Missing Windows download acceptance")
        if (response.kind == REJECT) return

        if (!HostAndroidFiles.isAvailable() || !f.file.isFile ||
            f.file.length() != f.size) throw IOException("Файл Android изменился")
        FileInputStream(f.file).use { input ->
            val buffer = ByteArray(MAX_CHUNK)
            var copied = 0L
            var window = 0
            while (copied < f.size) {
                requireLive()
                val need = minOf(MAX_CHUNK.toLong(), f.size - copied).toInt()
                var got = 0
                while (got < need) {
                    val n = input.read(buffer, got, need - got)
                    if (n <= 0) throw IOException("Файл Android изменился во время передачи")
                    got += n
                }
                send(Packet(DATA, id, buffer.copyOf(need)))
                copied += need
                window += need
                if (window >= WINDOW_BYTES || copied == f.size) {
                    val answer = readPacket()
                    if (answer.id != id || answer.kind !in listOf(ACK, CANCEL))
                        throw IOException("Wrong download checkpoint")
                    if (answer.kind == CANCEL) return
                    window = 0
                }
            }
        }
        send(Packet(DONE, id))
        val reply = readPacket()
        if (reply.id != id || reply.kind !in listOf(ACK, CANCEL))
            throw IOException("Remote file completion not acknowledged")
    }

    private fun upload(packet: Packet) {
        val fs = files
        val metadata = try { json(packet) } catch (_: Exception) {
            send(Packet(REJECT, packet.id)); return
        }
        val name = metadata.optString("name")
        val destination = metadata.optString("directory")
        val size = metadata.optLong("size", -1)
        if (fs == null || !HostAndroidFiles.validName(name) ||
            size !in 0..MAX_FILE || destination.isBlank()) {
            send(Packet(REJECT, packet.id)); return
        }
        val temporary = try { fs.createTemporaryFile(destination, name) } catch (_: Exception) {
            send(Packet(REJECT, packet.id)); return
        }
        var completed = false
        try {
            FileOutputStream(temporary).use { output ->
                send(Packet(ACCEPT, packet.id))
                var received = 0L
                var window = 0
                while (true) {
                    val part = readPacket()
                    if (part.id != packet.id) throw IOException("File transfer ID changed")
                    when (part.kind) {
                        DATA -> {
                            if (part.payload.size.toLong() > size - received)
                                throw IOException("Incoming file exceeded declared size")
                            requireLive()
                            output.write(part.payload)
                            received += part.payload.size
                            window += part.payload.size
                            if (window >= WINDOW_BYTES || received == size) {
                                send(Packet(ACK, packet.id))
                                window = 0
                            }
                        }
                        CANCEL -> {
                            send(Packet(ACK, packet.id))
                            return
                        }
                        DONE -> {
                            if (received != size) throw IOException("Incomplete uploaded file")
                            output.flush()
                            // Save is complete only after output stream closes.
                            break
                        }
                        else -> throw IOException("Invalid upload packet")
                    }
                }
            }
            requireLive()
            fs.finishFile(temporary, destination, name)
            completed = true
            send(Packet(ACK, packet.id))
        } finally {
            if (!completed) fs.deleteIncomplete(temporary)
        }
    }
}
