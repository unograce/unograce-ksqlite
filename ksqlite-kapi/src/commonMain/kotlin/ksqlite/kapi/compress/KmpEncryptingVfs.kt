/*
 * Copyright (C) 2026 Maanrifa Bacar Ali
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package ksqlite.kapi.compress

import ksqlite.capi.vfs.callbacks.SqliteVfsAccessResult
import ksqlite.kapi.net.RemoteRangeClient
import ksqlite.kapi.vfs.ManagedVirtualFileSystem
import ksqlite.kapi.vfs.VirtualFile
import ksqlite.types.SqliteAccessFlag
import ksqlite.types.SqliteOpenFlag
import ksqlite.types.SqliteResultCode

/**
 * Fixed-stride block framing for outer SQLite containers encrypted in pure Kotlin via [PageCipher].
 *
 * Layout:
 * - Bytes `0..7`: ASCII magic `"KSQLENC1"`
 * - Bytes `8..15`: `plainSize` (`Long`, big-endian)
 * - Bytes `16..19`: `plainBlockSize` (`Int`, big-endian)
 * - Bytes `20..23`: `cipherBlockSize` (`Int`, big-endian)
 * - Remaining bytes: `ceil(plainSize / plainBlockSize)` blocks, each of size `cipherBlockSize`.
 */
public object KmpEncryptedContainerFormat {

    public const val MAGIC: String = "KSQLENC1"
    public const val HEADER_SIZE: Int = 24
    public const val DEFAULT_BLOCK_SIZE: Int = 16_384

    public data class Header(
        val plainSize: Long,
        val plainBlockSize: Int,
        val cipherBlockSize: Int
    )

    public fun parseHeader(bytes: ByteArray): Header {
        require(bytes.size >= HEADER_SIZE) {
            "Encrypted container header too short: ${bytes.size} bytes"
        }
        val magic = bytes.decodeToString(0, 8)
        require(magic == MAGIC) { "Invalid encrypted container magic: $magic" }
        val plainSize = readLongBE(bytes, 8)
        val plainBlockSize = readIntBE(bytes, 16)
        val cipherBlockSize = readIntBE(bytes, 20)
        require(plainSize >= 0L) { "Invalid plainSize: $plainSize" }
        require(plainBlockSize > 0) { "Invalid plainBlockSize: $plainBlockSize" }
        require(cipherBlockSize >= plainBlockSize) {
            "Invalid cipherBlockSize: $cipherBlockSize < $plainBlockSize"
        }
        return Header(
            plainSize = plainSize,
            plainBlockSize = plainBlockSize,
            cipherBlockSize = cipherBlockSize
        )
    }

    public fun buildHeader(plainSize: Long, plainBlockSize: Int, cipherBlockSize: Int): ByteArray {
        val header = ByteArray(HEADER_SIZE)
        MAGIC.encodeToByteArray().copyInto(header, 0)
        writeLongBE(header, 8, plainSize)
        writeIntBE(header, 16, plainBlockSize)
        writeIntBE(header, 20, cipherBlockSize)
        return header
    }

    public fun encryptBytes(
        plain: ByteArray,
        cipher: PageCipher,
        plainBlockSize: Int = DEFAULT_BLOCK_SIZE
    ): ByteArray {
        require(plainBlockSize > 0) { "plainBlockSize must be positive, got $plainBlockSize" }
        val blockCount = if (plain.isEmpty()) 0 else ((plain.size + plainBlockSize - 1) / plainBlockSize)
        if (blockCount == 0) {
            val probe = cipher.encrypt(ByteArray(plainBlockSize))
            return buildHeader(0L, plainBlockSize, probe.size)
        }
        val encryptedBlocks = ArrayList<ByteArray>(blockCount)
        var cipherBlockSize = -1
        for (i in 0 until blockCount) {
            val start = i * plainBlockSize
            val end = minOf(start + plainBlockSize, plain.size)
            val block = ByteArray(plainBlockSize)
            plain.copyInto(block, destinationOffset = 0, startIndex = start, endIndex = end)
            val enc = cipher.encrypt(block)
            if (cipherBlockSize < 0) {
                cipherBlockSize = enc.size
            } else {
                require(enc.size == cipherBlockSize) {
                    "Variable cipher block size not supported: expected $cipherBlockSize, got ${enc.size}"
                }
            }
            encryptedBlocks.add(enc)
        }
        val out = ByteArray(HEADER_SIZE + blockCount * cipherBlockSize)
        buildHeader(plain.size.toLong(), plainBlockSize, cipherBlockSize).copyInto(out, 0)
        for (i in 0 until blockCount) {
            encryptedBlocks[i].copyInto(out, HEADER_SIZE + i * cipherBlockSize)
        }
        return out
    }

    private fun readIntBE(b: ByteArray, offset: Int): Int =
        ((b[offset].toInt() and 0xff) shl 24) or
            ((b[offset + 1].toInt() and 0xff) shl 16) or
            ((b[offset + 2].toInt() and 0xff) shl 8) or
            (b[offset + 3].toInt() and 0xff)

    private fun writeIntBE(b: ByteArray, offset: Int, v: Int) {
        b[offset] = ((v ushr 24) and 0xff).toByte()
        b[offset + 1] = ((v ushr 16) and 0xff).toByte()
        b[offset + 2] = ((v ushr 8) and 0xff).toByte()
        b[offset + 3] = (v and 0xff).toByte()
    }

    private fun readLongBE(b: ByteArray, offset: Int): Long =
        ((readIntBE(b, offset).toLong() and 0xffffffffL) shl 32) or
            (readIntBE(b, offset + 4).toLong() and 0xffffffffL)

    private fun writeLongBE(b: ByteArray, offset: Int, v: Long) {
        writeIntBE(b, offset, (v ushr 32).toInt())
        writeIntBE(b, offset + 4, v.toInt())
    }
}

/**
 * Read-only [ManagedVirtualFileSystem] that transparently decrypts fixed-block outer SQLite
 * container files formatted with [KmpEncryptedContainerFormat] using [cipher].
 */
public class KmpEncryptingVfs(
    name: String,
    private val client: RemoteRangeClient,
    private val cipher: PageCipher,
    private val cacheCapacity: Int = DEFAULT_CACHE_CAPACITY
) : ManagedVirtualFileSystem(name = name) {

    init {
        require(cacheCapacity >= 0) { "cacheCapacity must be non-negative, got $cacheCapacity" }
    }

    override fun accessResult(name: String, flags: SqliteAccessFlag): SqliteVfsAccessResult {
        if (name.endsWith("-journal") || name.endsWith("-wal") || name.endsWith("-shm")) {
            return SqliteVfsAccessResult.Success(false)
        }
        if (flags == SqliteAccessFlag.READWRITE) {
            return SqliteVfsAccessResult.Success(false)
        }
        return try {
            SqliteVfsAccessResult.Success(client.contentLength(name) >= KmpEncryptedContainerFormat.HEADER_SIZE)
        } catch (_: Throwable) {
            SqliteVfsAccessResult.Failure(SqliteResultCode.IOERR.ACCESS)
        }
    }

    override fun open(
        fileName: String?,
        flags: SqliteOpenFlag.Vfs
    ): VirtualFile {
        val uri = requireNotNull(fileName) { "Encrypted container URI/path must not be null" }
        val headerBytes = client.readRange(uri, 0L, (KmpEncryptedContainerFormat.HEADER_SIZE - 1).toLong())
        val header = KmpEncryptedContainerFormat.parseHeader(headerBytes)
        return KmpEncryptingFile(
            uri = uri,
            client = client,
            cipher = cipher,
            header = header,
            cacheCapacity = cacheCapacity
        )
    }

    public companion object {
        public const val DEFAULT_CACHE_CAPACITY: Int = 64
    }
}

private class KmpEncryptingFile(
    private val uri: String,
    private val client: RemoteRangeClient,
    private val cipher: PageCipher,
    private val header: KmpEncryptedContainerFormat.Header,
    private val cacheCapacity: Int
) : VirtualFile {

    private val blockCache = LinkedHashMap<Long, ByteArray>(
        if (cacheCapacity > 0) cacheCapacity else 1,
        0.75f,
        true
    )

    override fun close(): SqliteResultCode {
        blockCache.clear()
        return SqliteResultCode.OK
    }

    override fun fileSize(): Long = header.plainSize

    override fun read(buffer: ByteArray, amount: Int, offset: Long): SqliteResultCode {
        if (amount == 0) return SqliteResultCode.OK
        if (offset < 0L || offset >= header.plainSize) {
            buffer.fill(0, 0, amount)
            return SqliteResultCode.IOERR.SHORT_READ
        }

        val available = minOf(amount.toLong(), header.plainSize - offset).toInt()
        val blockSize = header.plainBlockSize.toLong()
        var written = 0

        try {
            while (written < available) {
                val pos = offset + written
                val blockIndex = pos / blockSize
                val blockOffset = (pos % blockSize).toInt()
                val block = getOrLoadBlock(blockIndex)
                val toCopy = minOf(available - written, header.plainBlockSize - blockOffset)
                block.copyInto(
                    destination = buffer,
                    destinationOffset = written,
                    startIndex = blockOffset,
                    endIndex = blockOffset + toCopy
                )
                written += toCopy
            }
        } catch (_: Throwable) {
            buffer.fill(0, 0, amount)
            return SqliteResultCode.IOERR.READ
        }

        if (available < amount) {
            buffer.fill(0, available, amount)
            return SqliteResultCode.IOERR.SHORT_READ
        }
        return SqliteResultCode.OK
    }

    private fun getOrLoadBlock(blockIndex: Long): ByteArray {
        if (cacheCapacity > 0) {
            blockCache[blockIndex]?.let { return it }
        }
        val start = KmpEncryptedContainerFormat.HEADER_SIZE.toLong() + blockIndex * header.cipherBlockSize.toLong()
        val end = start + header.cipherBlockSize.toLong() - 1L
        val encrypted = client.readRange(uri, start, end)
        require(encrypted.size == header.cipherBlockSize) {
            "Expected ${header.cipherBlockSize} encrypted bytes for block $blockIndex, got ${encrypted.size}"
        }
        val decrypted = cipher.decrypt(encrypted)
        require(decrypted.size >= header.plainBlockSize) {
            "Expected at least ${header.plainBlockSize} decrypted bytes, got ${decrypted.size}"
        }
        if (cacheCapacity > 0) {
            if (blockCache.size >= cacheCapacity) {
                val eldestKey = blockCache.keys.firstOrNull()
                if (eldestKey != null) blockCache.remove(eldestKey)
            }
            blockCache[blockIndex] = decrypted
        }
        return decrypted
    }
}
