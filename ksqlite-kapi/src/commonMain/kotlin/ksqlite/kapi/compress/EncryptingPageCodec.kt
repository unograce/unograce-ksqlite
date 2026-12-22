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

import dev.whyoleg.cryptography.CryptographyProvider
import dev.whyoleg.cryptography.algorithms.AES
import dev.whyoleg.cryptography.algorithms.ChaCha20Poly1305

/**
 * Symmetric cipher hook used by [EncryptingPageCodec] to encrypt compressed pages on pack
 * and decrypt them in Kotlin before decompression.
 */
public interface PageCipher {

    public fun encrypt(plain: ByteArray): ByteArray

    public fun decrypt(cipherText: ByteArray): ByteArray
}

/**
 * Algorithms supported via `whyoleg/cryptography-kotlin` in [KmpCryptoRegistry].
 */
public enum class KmpCipherAlgorithm(
    public val id: String,
    public val label: String,
    public val keySizeBytes: Int
) {
    AES_GCM_256("aes_gcm_256", "AES-256 GCM", 32),
    AES_GCM_128("aes_gcm_128", "AES-128 GCM", 16),
    AES_CBC_256("aes_cbc_256", "AES-256 CBC", 32),
    AES_CBC_128("aes_cbc_128", "AES-128 CBC", 16),
    AES_CTR_256("aes_ctr_256", "AES-256 CTR", 32),
    CHACHA20_POLY1305("chacha20_poly1305", "ChaCha20-Poly1305", 32)
}

/**
 * Discovers and constructs [PageCipher] instances backed by `whyoleg/cryptography-kotlin`
 * (`CryptographyProvider.Default`) for the current platform.
 */
public object KmpCryptoRegistry {

    public fun isSupported(algorithm: KmpCipherAlgorithm): Boolean {
        val provider = CryptographyProvider.Default
        return when (algorithm) {
            KmpCipherAlgorithm.AES_GCM_256,
            KmpCipherAlgorithm.AES_GCM_128 -> provider.getOrNull(AES.GCM) != null
            KmpCipherAlgorithm.AES_CBC_256,
            KmpCipherAlgorithm.AES_CBC_128 -> provider.getOrNull(AES.CBC) != null
            KmpCipherAlgorithm.AES_CTR_256 -> provider.getOrNull(AES.CTR) != null
            KmpCipherAlgorithm.CHACHA20_POLY1305 -> provider.getOrNull(ChaCha20Poly1305) != null
        }
    }

    public fun availableAlgorithms(): List<KmpCipherAlgorithm> =
        KmpCipherAlgorithm.entries.filter { isSupported(it) }

    public fun createCipher(
        algorithm: KmpCipherAlgorithm,
        keyMaterial: ByteArray
    ): PageCipher {
        val provider = CryptographyProvider.Default
        val keyBytes = deriveKeyBytes(keyMaterial, algorithm.keySizeBytes)

        return when (algorithm) {
            KmpCipherAlgorithm.AES_GCM_256,
            KmpCipherAlgorithm.AES_GCM_128 -> {
                val alg = provider.get(AES.GCM)
                val key = alg.keyDecoder().decodeFromByteArrayBlocking(AES.Key.Format.RAW, keyBytes)
                val cipher = key.cipher()
                object : PageCipher {
                    override fun encrypt(plain: ByteArray): ByteArray = cipher.encryptBlocking(plain)
                    override fun decrypt(cipherText: ByteArray): ByteArray = cipher.decryptBlocking(cipherText)
                }
            }

            KmpCipherAlgorithm.AES_CBC_256,
            KmpCipherAlgorithm.AES_CBC_128 -> {
                val alg = provider.get(AES.CBC)
                val key = alg.keyDecoder().decodeFromByteArrayBlocking(AES.Key.Format.RAW, keyBytes)
                val cipher = key.cipher()
                object : PageCipher {
                    override fun encrypt(plain: ByteArray): ByteArray = cipher.encryptBlocking(plain)
                    override fun decrypt(cipherText: ByteArray): ByteArray = cipher.decryptBlocking(cipherText)
                }
            }

            KmpCipherAlgorithm.AES_CTR_256 -> {
                val alg = provider.get(AES.CTR)
                val key = alg.keyDecoder().decodeFromByteArrayBlocking(AES.Key.Format.RAW, keyBytes)
                val cipher = key.cipher()
                object : PageCipher {
                    override fun encrypt(plain: ByteArray): ByteArray = cipher.encryptBlocking(plain)
                    override fun decrypt(cipherText: ByteArray): ByteArray = cipher.decryptBlocking(cipherText)
                }
            }

            KmpCipherAlgorithm.CHACHA20_POLY1305 -> {
                val alg = provider.get(ChaCha20Poly1305)
                val key = alg.keyDecoder().decodeFromByteArrayBlocking(ChaCha20Poly1305.Key.Format.RAW, keyBytes)
                val cipher = key.cipher()
                object : PageCipher {
                    override fun encrypt(plain: ByteArray): ByteArray = cipher.encryptBlocking(plain)
                    override fun decrypt(cipherText: ByteArray): ByteArray = cipher.decryptBlocking(cipherText)
                }
            }
        }
    }

    public fun deriveKeyBytes(keyMaterial: ByteArray, sizeBytes: Int): ByteArray {
        require(keyMaterial.isNotEmpty()) { "Key material must not be empty" }
        if (keyMaterial.size == sizeBytes) return keyMaterial.copyOf()
        val out = ByteArray(sizeBytes)
        for (i in 0 until maxOf(sizeBytes, keyMaterial.size)) {
            val idx = i % sizeBytes
            val src = keyMaterial[i % keyMaterial.size].toInt() and 0xff
            out[idx] = ((out[idx].toInt() xor (src + i * 31)) and 0xff).toByte()
        }
        return out
    }
}

/**
 * Decorates a [PageCodec] to compress-then-encrypt pages in pure Kotlin.
 */
public class EncryptingPageCodec(
    private val delegate: PageCodec,
    private val cipher: PageCipher
) : PageCodec, AutoCloseable {

    public constructor(
        delegate: PageCodec,
        algorithm: KmpCipherAlgorithm,
        keyMaterial: ByteArray
    ) : this(delegate, KmpCryptoRegistry.createCipher(algorithm, keyMaterial))

    override fun compress(input: ByteArray, dictionary: ByteArray?): ByteArray {
        val compressed = delegate.compress(input, dictionary)
        return cipher.encrypt(compressed)
    }

    override fun decompress(input: ByteArray, dictionary: ByteArray?): ByteArray {
        val compressed = cipher.decrypt(input)
        return delegate.decompress(compressed, dictionary)
    }

    override fun close() {
        if (delegate is AutoCloseable) {
            delegate.close()
        }
    }
}
