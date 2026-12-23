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

class EncryptingVfsTest {

    @Test
    fun allAvailableAlgorithmsRoundTrip() {
        val available = CryptoRegistry.availableAlgorithms()
        assertTrue(available.isNotEmpty(), "Expected at least one KMP cipher algorithm on this platform")

        val key = "ksqlite-crypto-test-key".encodeToByteArray()
        val wrongKey = "wrong-key-material".encodeToByteArray()
        val plain = ByteArray(4096) { i -> ((i * 7 + 13) and 0xff).toByte() }

        for (alg in available) {
            val cipher = CryptoRegistry.createCipher(alg, key)
            val enc1 = cipher.encrypt(plain)
            val enc2 = cipher.encrypt(plain)
            assertTrue(enc1.size > plain.size, "$alg should include IV/tag overhead")
            assertFalse(enc1.contentEquals(enc2), "$alg should use distinct IVs")
            assertContentEquals(plain, cipher.decrypt(enc1), "$alg round-trip failed")
            assertContentEquals(plain, cipher.decrypt(enc2), "$alg round-trip failed")

            val wrongCipher = CryptoRegistry.createCipher(alg, wrongKey)
            val wrongOk = runCatching { wrongCipher.decrypt(enc1) }.getOrNull()
            assertFalse(wrongOk != null && plain.contentEquals(wrongOk), "$alg decrypted with wrong key")
        }
    }

    @Test
    fun encryptingVfsReadsEncryptedSqliteContainer() = runSqliteTest { sqlite ->
        val alg = CryptoRegistry.availableAlgorithms().first()
        val key = "ksqlite-encrypting-vfs-key".encodeToByteArray()
        val cipher = CryptoRegistry.createCipher(alg, key)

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

        val encryptedBytes = EncryptedContainerFormat.encryptBytes(plainBytes, cipher, plainBlockSize = 4096)
        val memClient = object : ksqlite.kapi.net.RemoteRangeClient {
            override fun contentLength(uri: String): Long = encryptedBytes.size.toLong()
            override fun readRange(uri: String, startInclusive: Long, endInclusive: Long): ByteArray =
                encryptedBytes.copyOfRange(startInclusive.toInt(), (endInclusive + 1L).toInt())
        }

        val vfs = EncryptingVfs(name = "test_kmp_outer_enc_vfs", client = memClient, cipher = cipher)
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
