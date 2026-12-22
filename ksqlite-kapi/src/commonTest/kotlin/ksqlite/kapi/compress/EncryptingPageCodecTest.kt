package ksqlite.kapi.compress

import ksqlite.kapi.buffer.readBytes
import ksqlite.kapi.runSqliteTest
import ksqlite.types.SqliteOpenFlag
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class EncryptingPageCodecTest {

    private val identityCodec = object : PageCodec {
        override fun compress(input: ByteArray, dictionary: ByteArray?): ByteArray = input.copyOf()
        override fun decompress(input: ByteArray, dictionary: ByteArray?): ByteArray = input.copyOf()
    }

    @Test
    fun allAvailableKmpAlgorithmsRoundTrip() {
        val available = KmpCryptoRegistry.availableAlgorithms()
        assertTrue(available.isNotEmpty(), "Expected at least one KMP cipher algorithm on this platform")

        val key = "ksqlite-kmp-crypto-test-key".encodeToByteArray()
        val wrongKey = "wrong-key-material".encodeToByteArray()
        val plain = ByteArray(4096) { i -> ((i * 7 + 13) and 0xff).toByte() }

        for (alg in available) {
            val codec = EncryptingPageCodec(identityCodec, alg, key)
            val enc1 = codec.compress(plain)
            val enc2 = codec.compress(plain)
            assertTrue(enc1.size > plain.size, "$alg should include IV/tag overhead")
            assertFalse(enc1.contentEquals(enc2), "$alg should use distinct IVs")
            assertContentEquals(plain, codec.decompress(enc1), "$alg round-trip failed")
            assertContentEquals(plain, codec.decompress(enc2), "$alg round-trip failed")

            val wrongCodec = EncryptingPageCodec(identityCodec, alg, wrongKey)
            val wrongOk = runCatching { wrongCodec.decompress(enc1) }.getOrNull()
            assertFalse(wrongOk != null && plain.contentEquals(wrongOk), "$alg decrypted with wrong key")
        }
    }

    @Test
    fun compressedPageVfsWorksWithWhyolegKmpCrypto() = runSqliteTest { sqlite ->
        val alg = KmpCryptoRegistry.availableAlgorithms().first()
        val key = "ksqlite-kmp-crypto-vfs-key".encodeToByteArray()
        val codec = EncryptingPageCodec(identityCodec, alg, key)

        val sourceBytes = sqlite.open(":memory:", SqliteOpenFlag.READWRITE or SqliteOpenFlag.CREATE).use { src ->
            src.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT NOT NULL);")
            src.execute("INSERT INTO items (id, name) VALUES (1, 'alpha'), (2, 'beta');")
            src.serialize().let { ser ->
                when (ser) {
                    is ksqlite.kapi.connection.SerializeResult.Mutable -> ser.buffer.use { it.readBytes() }
                    is ksqlite.kapi.connection.SerializeResult.Immutable -> ser.buffer.readBytes()
                    is ksqlite.kapi.connection.SerializeResult.Failure -> error("serialize failed")
                }
            }
        }

        sqlite.open(":memory:", SqliteOpenFlag.READWRITE or SqliteOpenFlag.CREATE).use { outerDb ->
            CompressedPagePacker.pack(
                sourceBytes = sourceBytes,
                outerDb = outerDb,
                pageSize = 4096,
                codec = codec
            )

            val vfs = CompressedPageVfs(
                name = "test_kmp_crypto_vfs",
                codec = codec,
                cacheCapacity = 8,
                ownsOuterConnection = false,
                outerOpener = { outerDb }
            )
            sqlite.virtualFileSystems.register(vfs, makeDefault = false)
            try {
                sqlite.open("kmp_crypto.db", SqliteOpenFlag.READONLY, "test_kmp_crypto_vfs").use { inner ->
                    inner.prepare("SELECT name FROM items WHERE id = 2;").use { stmt ->
                        val row = assertNotNull(stmt.step())
                        assertEquals("beta", row.getString(0))
                    }
                }
            } finally {
                sqlite.virtualFileSystems.unregister(vfs)
                vfs.close()
            }
        }
    }

    @Test
    fun kmpEncryptingVfsReadsEncryptedSqliteContainer() = runSqliteTest { sqlite ->
        val alg = KmpCryptoRegistry.availableAlgorithms().first()
        val key = "ksqlite-kmp-outer-vfs-key".encodeToByteArray()
        val cipher = KmpCryptoRegistry.createCipher(alg, key)

        val plainBytes = sqlite.open(":memory:", SqliteOpenFlag.READWRITE or SqliteOpenFlag.CREATE).use { src ->
            src.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT NOT NULL);")
            src.execute("INSERT INTO items (id, name) VALUES (1, 'alpha'), (2, 'beta');")
            src.serialize().let { ser ->
                when (ser) {
                    is ksqlite.kapi.connection.SerializeResult.Mutable -> ser.buffer.use { it.readBytes() }
                    is ksqlite.kapi.connection.SerializeResult.Immutable -> ser.buffer.readBytes()
                    is ksqlite.kapi.connection.SerializeResult.Failure -> error("serialize failed")
                }
            }
        }

        val encryptedBytes = KmpEncryptedContainerFormat.encryptBytes(plainBytes, cipher, plainBlockSize = 4096)
        val memClient = object : ksqlite.kapi.net.RemoteRangeClient {
            override fun contentLength(uri: String): Long = encryptedBytes.size.toLong()
            override fun readRange(uri: String, startInclusive: Long, endInclusive: Long): ByteArray =
                encryptedBytes.copyOfRange(startInclusive.toInt(), (endInclusive + 1L).toInt())
        }

        val vfs = KmpEncryptingVfs(name = "test_kmp_outer_enc_vfs", client = memClient, cipher = cipher)
        sqlite.virtualFileSystems.register(vfs, makeDefault = false)
        try {
            sqlite.open("outer_enc.db", SqliteOpenFlag.READONLY, "test_kmp_outer_enc_vfs").use { db ->
                db.prepare("SELECT name FROM items WHERE id = 2;").use { stmt ->
                    val row = assertNotNull(stmt.step())
                    assertEquals("beta", row.getString(0))
                }
            }
        } finally {
            sqlite.virtualFileSystems.unregister(vfs)
            vfs.close()
        }
    }
}
