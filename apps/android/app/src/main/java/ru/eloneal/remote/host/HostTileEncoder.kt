package ru.eloneal.remote.host

import android.graphics.Bitmap
import android.os.SystemClock
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.zip.CRC32

/**
 * ERS4/JPEG: the EXISTING Windows viewer's 39-byte header and JPEG tiles.
 *
 * One instance belongs to a single Android E2E media worker. Android raw
 * RGBA buffers never leave the process and every onTile is additionally
 * protected by the owning session's live authorization check.
 *
 * Reuses mutable pixel, bitmap and JPEG buffers instead of allocating
 * a Bitmap for each changed 256x256 tile. The producer owns its captured
 * buffer; encode() is only called on the single consumer worker.
 */
internal class HostTileEncoder : AutoCloseable {
    internal class RgbaFrame(
        val width: Int,
        val height: Int,
        val rgba: ByteArray,
    ) {
        init {
            require(width in 2..3840 && height in 2..2160 &&
                width % 2 == 0 && height % 2 == 0 &&
                rgba.size == width * height * 4) {
                "Invalid bounded Android RGBA snapshot"
            }
        }
        fun erase() { rgba.fill(0) }
    }

    private var screenWidth = 0
    private var screenHeight = 0
    private var gridWidth = 0
    // First tile to examine after an intentionally interrupted frame.
    // Rotating the cursor prevents continuous motion at the top of the
    // display from starving tiles farther down.
    private var nextTileIndex = 0
    private var lastHashes = LongArray(0)
    private var sequence = 0L
    private var timestampUs = 0L
    private var resetPending = true

    private val pixels = IntArray(256 * 256)
    private val crc = CRC32()
    private val jpegOutput = ByteArrayOutputStream(48 * 1024)
    private val bitmapCache = HashMap<Int, Bitmap>()

    fun requestFullRefresh() {
        resetPending = true
        nextTileIndex = 0
    }

    fun encode(
        frame: RgbaFrame,
        quality: Int = 60,
        // Called only between complete tiles. A yielded tile keeps its
        // previous hash so the next RGBA snapshot will resend it.
        shouldYield: (sentTiles: Int) -> Boolean = { false },
        onTile: (ByteArray) -> Unit,
    ): Int {
        require(quality in 40..80)
        val sw = frame.width
        val sh = frame.height
        val source = frame.rgba
        require(source.size == sw * sh * 4) { "Android RGBA snapshot changed size" }
        val columns = (sw + 255) / 256
        val rows = (sh + 255) / 256
        if (screenWidth != sw || screenHeight != sh) {
            screenWidth = sw
            screenHeight = sh
            gridWidth = columns
            lastHashes = LongArray(columns * rows) { -1L }
            nextTileIndex = 0
            resetPending = true
        }

        var emitted = 0
        val tileCount = columns * rows
        // A reset must begin at (0,0), as required by the existing ERS4
        // decoder. For ordinary deltas, resume the next unsent tile.
        val start = if (resetPending) 0 else nextTileIndex
        for (step in 0 until tileCount) {
                val index = (start + step) % tileCount
                // Never hold on to an obsolete RGBA frame while a newer
                // snapshot waits or the WebSocket queue is congested.
                // Already sent tiles keep their sequence and hash; tiles
                // not yet sent are reconsidered against the next snapshot.
                if (shouldYield(emitted)) {
                    nextTileIndex = index
                    if (emitted > 0) resetPending = false
                    return emitted
                }
                val row = index / columns
                val column = index % columns
                val x = column * 256
                val y = row * 256
                val tw = minOf(256, sw - x)
                val th = minOf(256, sh - y)

                // Compare tile contents directly from the packed snapshot.
                // No raw tile copy or JPEG work is needed if it is unchanged.
                crc.reset()
                for (dy in 0 until th) {
                    crc.update(source, ((y + dy) * sw + x) * 4, tw * 4)
                }
                val fingerprint = crc.value
                val tileIndex = row * gridWidth + column
                if (!resetPending && lastHashes[tileIndex] == fingerprint) continue

                var out = 0
                for (dy in 0 until th) {
                    var offset = ((y + dy) * sw + x) * 4
                    repeat(tw) {
                        val r = source[offset++].toInt() and 0xff
                        val g = source[offset++].toInt() and 0xff
                        val b = source[offset++].toInt() and 0xff
                        offset++ // Alpha is not transmitted in JPEG.
                        pixels[out++] = (0xff shl 24) or (r shl 16) or (g shl 8) or b
                    }
                }

                val cacheKey = (tw shl 9) or th
                val bitmap = bitmapCache.getOrPut(cacheKey) {
                    Bitmap.createBitmap(tw, th, Bitmap.Config.ARGB_8888)
                }
                bitmap.setPixels(pixels, 0, tw, 0, 0, tw, th)
                jpegOutput.reset()
                check(bitmap.compress(Bitmap.CompressFormat.JPEG, quality, jpegOutput)) {
                    "Android JPEG tile encoding failed"
                }
                val jpeg = jpegOutput.toByteArray()
                require(jpeg.size in 4..1_048_576 &&
                    jpeg[0] == 0xff.toByte() &&
                    jpeg[1] == 0xd8.toByte() &&
                    jpeg[2] == 0xff.toByte() &&
                    jpeg[jpeg.lastIndex - 1] == 0xff.toByte() &&
                    jpeg[jpeg.lastIndex] == 0xd9.toByte()
                ) { "Invalid encoded ERS4 JPEG tile" }

                check(sequence < Long.MAX_VALUE) { "E2E tile sequence exhausted" }
                val nextSeq = sequence + 1
                val nextTime = maxOf(
                    SystemClock.elapsedRealtimeNanos() / 1000, timestampUs + 1,
                )
                val header = ByteBuffer.allocate(39).order(ByteOrder.BIG_ENDIAN)
                header.put(byteArrayOf('E'.code.toByte(), 'R'.code.toByte(),
                    'S'.code.toByte(), '4'.code.toByte()))
                header.putLong(nextSeq)
                header.putLong(nextTime)
                header.putShort(sw.toShort())
                header.putShort(sh.toShort())
                header.putShort(x.toShort())
                header.putShort(y.toShort())
                header.putShort(tw.toShort())
                header.putShort(th.toShort())
                header.put(if (resetPending && emitted == 0) 1.toByte() else 0.toByte())
                header.putShort(1.toShort())
                header.putInt(jpeg.size)
                check(header.position() == 39)

                // Only commit the tile hash/sequence once the authorized
                // encrypted transport accepted this tile. If interrupted,
                // fail the whole session rather than present corrupt deltas.
                onTile(header.array() + jpeg)
                sequence = nextSeq
                timestampUs = nextTime
                lastHashes[tileIndex] = fingerprint
                emitted++
        }
        nextTileIndex = 0
        // When a full refresh was yielded before the first tile, retain
        // its reset flag for the next snapshot. Otherwise it was sent
        // on the first tile at (0,0) and all future tiles are deltas.
        if (emitted > 0) resetPending = false
        return emitted
    }

    override fun close() {
        bitmapCache.values.forEach { it.recycle() }
        bitmapCache.clear()
        pixels.fill(0)
        jpegOutput.reset()
    }
}
