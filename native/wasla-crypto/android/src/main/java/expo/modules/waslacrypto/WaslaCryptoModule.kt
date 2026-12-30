package expo.modules.waslacrypto

import android.util.Base64
import expo.modules.kotlin.modules.Module
import expo.modules.kotlin.modules.ModuleDefinition
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * AES-256-GCM for photos and voice notes stored on this phone.
 * Format (same as iOS and the JavaScript fallback): nonce(12) || ciphertext || tag(16).
 * Runs off the main thread; a photo takes a few milliseconds.
 */
class WaslaCryptoModule : Module() {
  private val random = SecureRandom()

  override fun definition() = ModuleDefinition {
    Name("WaslaCrypto")

    AsyncFunction("sealBase64") { keyB64: String, dataB64: String ->
      val key = key(keyB64)
      val data = Base64.decode(dataB64, Base64.DEFAULT)
      val nonce = ByteArray(NONCE).also { random.nextBytes(it) }
      val cipher = Cipher.getInstance("AES/GCM/NoPadding")
      cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(TAG_BITS, nonce))
      Base64.encodeToString(nonce + cipher.doFinal(data), Base64.NO_WRAP)
    }

    AsyncFunction("openBase64") { keyB64: String, sealedB64: String ->
      val key = key(keyB64)
      val sealed = Base64.decode(sealedB64, Base64.DEFAULT)
      require(sealed.size > NONCE + TAG_BITS / 8) { "Invalid data" }
      val cipher = Cipher.getInstance("AES/GCM/NoPadding")
      cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BITS, sealed, 0, NONCE))
      Base64.encodeToString(cipher.doFinal(sealed, NONCE, sealed.size - NONCE), Base64.NO_WRAP)
    }

    /**
     * SHA-256 (lowercase hex) of a text's UTF-8 bytes: a group file's fingerprint is taken
     * over its whole data URI (GroupState.mediaHash). In JavaScript a 3.5 MB video took
     * almost two minutes on an emulator, and the chat showed it as missing meanwhile.
     */
    AsyncFunction("sha256Text") { text: String ->
      MessageDigest.getInstance("SHA-256").digest(text.toByteArray(Charsets.UTF_8))
        .joinToString("") { "%02x".format(it.toInt() and 0xff) }
    }

    /**
     * Ed25519: is `sig` a signature of `msg` by `pub` (all base64)? Synchronous, so the
     * JavaScript callers stay as they are (services/crypto/ed25519.js); tweetnacl took tens
     * of milliseconds per check on a phone, for every sealed push, handshake and group
     * message. The bundled net.i2p.crypto:eddsa on every Android: the platform's own Ed25519 (asked
     * for until Dec 2026) never passed the self-test on an Android 15 emulator, so every check there
     * was still made in JavaScript.
     * Platform verification is strict RFC 8032 (it refuses a malleated S that tweetnacl
     * takes): never used where every phone must agree, such as the group ledger.
     */
    Function("ed25519Verify") { msgB64: String, sigB64: String, pubB64: String ->
      val pub = Base64.decode(pubB64, Base64.DEFAULT)
      val sig = Base64.decode(sigB64, Base64.DEFAULT)
      if (pub.size != 32 || sig.size != 64) return@Function false
      val msg = Base64.decode(msgB64, Base64.DEFAULT)
      try {
        val key = net.i2p.crypto.eddsa.EdDSAPublicKey(net.i2p.crypto.eddsa.spec.EdDSAPublicKeySpec(pub, ED25519))
        val engine = net.i2p.crypto.eddsa.EdDSAEngine(MessageDigest.getInstance("SHA-512"))
        engine.initVerify(key)
        engine.update(msg)
        engine.verify(sig)
      } catch (e: Exception) {
        false
      }
    }

    /**
     * Ed25519: sign msg with the key made from a 32-byte seed (all base64). Synchronous, like the check
     * above. A signature in JavaScript took 150 to 340 ms (an emulator, Dec 2026), and one is made at every
     * sign-in, handshake and sealed push. The same bytes tweetnacl makes (Ed25519 is deterministic here).
     * null = couldn't, JavaScript signs (services/crypto/ed25519.js).
     */
    Function("ed25519Sign") { msgB64: String, seedB64: String ->
      try {
        val seed = Base64.decode(seedB64, Base64.DEFAULT)
        if (seed.size != 32) return@Function null
        // The bundled library (net.i2p.crypto:eddsa, plain Java), on every Android: the platform's
        // own Ed25519 isn't on every phone, and this one gives the same bytes everywhere.
        val key = net.i2p.crypto.eddsa.EdDSAPrivateKey(net.i2p.crypto.eddsa.spec.EdDSAPrivateKeySpec(seed, ED25519))
        seed.fill(0)
        val engine = net.i2p.crypto.eddsa.EdDSAEngine(MessageDigest.getInstance("SHA-512"))
        engine.initSign(key)
        engine.update(Base64.decode(msgB64, Base64.DEFAULT))
        val sig = engine.sign()
        if (sig.size == 64) Base64.encodeToString(sig, Base64.NO_WRAP) else null
      } catch (e: Exception) {
        null
      }
    }

    /**
     * X25519: the shared secret of our secret key and their public key (32 raw bytes each, base64),
     * as nacl.scalarMult gives it. null = not here or refused (a degenerate key): JavaScript computes
     * it (services/crypto/x25519.js), and its callers refuse an all-zero result as before.
     */
    Function("x25519") { secretB64: String, publicB64: String ->
      x25519(Base64.decode(secretB64, Base64.DEFAULT), Base64.decode(publicB64, Base64.DEFAULT))
        ?.let { Base64.encodeToString(it, Base64.NO_WRAP) }
    }

    /** X25519: the public key of a secret key (the shared secret with the base point, 9). */
    Function("x25519Public") { secretB64: String ->
      val base = ByteArray(32); base[0] = 9
      x25519(Base64.decode(secretB64, Base64.DEFAULT), base)?.let { Base64.encodeToString(it, Base64.NO_WRAP) }
    }

    /**
     * X-Wing (draft-connolly-cfrg-xwing-kem, as @noble/post-quantum 0.7.1 builds it) encapsulation to
     * a 1,216-byte public key (ML-KEM-768 1,184 ‖ X25519 32), base64: { ct, ss } in base64 (1,120 and
     * 32 bytes), or null. In JavaScript one costs tens of milliseconds on Hermes, and a group's stored
     * file makes one per member (review, 13 Dec 2026). Random each time: services/crypto/PqKeys.js
     * checks one against JavaScript's decapsulation before it uses any (a wrong answer is never used).
     *   ss = SHA3-256(ssM ‖ ssX ‖ ctX ‖ pkX ‖ "\\.//^\\")
     */
    Function("xwingEncap") { pkB64: String ->
      try {
        val pk = Base64.decode(pkB64, Base64.DEFAULT)
        if (pk.size != 1216) return@Function null
        val pkM = pk.copyOfRange(0, 1184)
        val pkX = pk.copyOfRange(1184, 1216)
        val random = SecureRandom()
        val kem = org.bouncycastle.pqc.crypto.mlkem.MLKEMGenerator(random).generateEncapsulated(
          org.bouncycastle.pqc.crypto.mlkem.MLKEMPublicKeyParameters(org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters.ml_kem_768, pkM),
        )
        val ssM = kem.secret
        val ctM = kem.encapsulation
        if (ssM.size != 32 || ctM.size != 1088) return@Function null
        val esk = ByteArray(32)
        org.bouncycastle.math.ec.rfc7748.X25519.generatePrivateKey(random, esk)
        val ctX = ByteArray(32)
        org.bouncycastle.math.ec.rfc7748.X25519.generatePublicKey(esk, 0, ctX, 0)
        val ssX = ByteArray(32)
        if (!org.bouncycastle.math.ec.rfc7748.X25519.calculateAgreement(esk, 0, pkX, 0, ssX, 0)) return@Function null
        val label = byteArrayOf(0x5C, 0x2E, 0x2F, 0x2F, 0x5E, 0x5C)
        val digest = org.bouncycastle.crypto.digests.SHA3Digest(256)
        for (part in listOf(ssM, ssX, ctX, pkX, label)) digest.update(part, 0, part.size)
        val ss = ByteArray(32)
        digest.doFinal(ss, 0)
        esk.fill(0)
        mapOf(
          "ct" to Base64.encodeToString(ctM + ctX, Base64.NO_WRAP),
          "ss" to Base64.encodeToString(ss, Base64.NO_WRAP),
        )
      } catch (e: Throwable) {
        null
      }
    }

    /**
     * X-Wing decapsulation (18 Dec 2026): opens a v3 push's post-quantum part. In JavaScript it took
     * 120 to 170 ms warm on a Huawei Mate 20 and a cold start paid more, before every ring of a call
     * to a closed phone (measured on 18 Dec 2026). Given the parts JavaScript expands from our seed
     * (PqKeys.extensionPartsFrom: the 64-byte ML-KEM d‖z and the 32-byte X25519 scalar), the
     * 1,120-byte ciphertext (ML-KEM 1,088 ‖ X25519 32): the 32-byte secret in base64, or null.
     * services/crypto/PqKeys.js checks it against a fixed case before it uses any.
     *   ss = SHA3-256(ssM ‖ ssX ‖ ctX ‖ pkX ‖ "\\.//^\\")
     */
    Function("xwingDecap") { ctB64: String, mlkemB64: String, xB64: String ->
      try {
        val ct = Base64.decode(ctB64, Base64.DEFAULT)
        val seedM = Base64.decode(mlkemB64, Base64.DEFAULT)
        val skX = Base64.decode(xB64, Base64.DEFAULT)
        if (ct.size != 1120 || seedM.size != 64 || skX.size != 32) return@Function null
        val ctM = ct.copyOfRange(0, 1088)
        val ctX = ct.copyOfRange(1088, 1120)
        val sk = org.bouncycastle.pqc.crypto.mlkem.MLKEMPrivateKeyParameters(org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters.ml_kem_768, seedM)
        val ssM = org.bouncycastle.pqc.crypto.mlkem.MLKEMExtractor(sk).extractSecret(ctM)
        if (ssM.size != 32) return@Function null
        val pkX = ByteArray(32)
        org.bouncycastle.math.ec.rfc7748.X25519.generatePublicKey(skX, 0, pkX, 0)
        val ssX = ByteArray(32)
        if (!org.bouncycastle.math.ec.rfc7748.X25519.calculateAgreement(skX, 0, ctX, 0, ssX, 0)) return@Function null
        val label = byteArrayOf(0x5C, 0x2E, 0x2F, 0x2F, 0x5E, 0x5C)
        val digest = org.bouncycastle.crypto.digests.SHA3Digest(256)
        for (part in listOf(ssM, ssX, ctX, pkX, label)) digest.update(part, 0, part.size)
        val ss = ByteArray(32)
        digest.doFinal(ss, 0)
        seedM.fill(0)
        skX.fill(0)
        ssM.fill(0)
        ssX.fill(0)
        Base64.encodeToString(ss, Base64.NO_WRAP)
      } catch (e: Throwable) {
        null
      }
    }

    // ─── Files fetched phone to phone (services/transport/FileStream.js, protocol 2) ───
    // The same bytes the JavaScript code makes, but off its thread: a 10 MB video
    // froze the app for many seconds there. A piece on the wire:
    //   ['W'][2][item k][part p][seq: uint32 big-endian][1 = last] ‖ ChaCha20-Poly1305(ciphertext ‖ tag)
    // with the 9-byte header as associated data and its last 7 bytes (then 5 zeros) as nonce.
    // Needs Android 9 (the cipher); older phones throw and JavaScript does the work.

    /** The file as encrypted pieces (base64 each), with its size and SHA-256. */
    AsyncFunction("streamSeal") { keyB64: String, k: Int, p: Int, dataB64: String ->
      val key = streamKey(keyB64)
      val data = Base64.decode(dataB64, Base64.DEFAULT)
      val n = maxOf(1, (data.size + CHUNK - 1) / CHUNK)
      val pieces = ArrayList<String>(n)
      for (seq in 0 until n) {
        val head = header(k, p, seq, seq == n - 1)
        val from = seq * CHUNK
        val cipher = streamCipher()
        cipher.init(Cipher.ENCRYPT_MODE, key, IvParameterSpec(nonce(head)))
        cipher.updateAAD(head)
        pieces.add(Base64.encodeToString(head + cipher.doFinal(data, from, minOf(CHUNK, data.size - from)), Base64.NO_WRAP))
      }
      mapOf(
        "h" to Base64.encodeToString(MessageDigest.getInstance("SHA-256").digest(data), Base64.NO_WRAP),
        "size" to data.size,
        "pieces" to pieces
      )
    }

    /** The file (base64) from its pieces, or an error: a piece out of place or altered, or the wrong SHA-256. */
    AsyncFunction("streamOpen") { keyB64: String, p: Int, size: Int, hashB64: String, pieces: List<String> ->
      val key = streamKey(keyB64)
      require(size >= 0 && size <= MAX_FILE) { "Invalid size" }
      val n = maxOf(1, (size + CHUNK - 1) / CHUNK)
      require(pieces.size == n) { "Pieces missing" }
      val out = ByteArray(size)
      var offset = 0
      for (seq in 0 until n) {
        val frame = Base64.decode(pieces[seq], Base64.DEFAULT)
        require(frame.size > HEAD + TAG_BITS / 8 && frame.size <= HEAD + CHUNK + TAG_BITS / 8) { "Invalid piece" }
        val head = frame.copyOfRange(0, HEAD)
        // Its own header must say this place: the header is the nonce, so a moved piece would still open.
        require(head.contentEquals(header(head[2].toInt() and 0xff, p, seq, seq == n - 1))) { "Piece out of place" }
        val cipher = streamCipher()
        cipher.init(Cipher.DECRYPT_MODE, key, IvParameterSpec(nonce(head)))
        cipher.updateAAD(head)
        val plain = cipher.doFinal(frame, HEAD, frame.size - HEAD)
        require(offset + plain.size <= size) { "Too long" }
        System.arraycopy(plain, 0, out, offset, plain.size)
        offset += plain.size
      }
      require(offset == size) { "Too short" }
      val want = Base64.decode(hashB64, Base64.DEFAULT)
      require(MessageDigest.isEqual(MessageDigest.getInstance("SHA-256").digest(out), want)) { "Wrong file" }
      Base64.encodeToString(out, Base64.NO_WRAP)
    }
  }

  private fun streamKey(b64: String): SecretKeySpec {
    val raw = Base64.decode(b64, Base64.DEFAULT)
    require(raw.size == 32) { "Invalid key" }
    return SecretKeySpec(raw, "ChaCha20")
  }

  private fun header(k: Int, p: Int, seq: Int, last: Boolean): ByteArray = byteArrayOf(
    0x57, 2, k.toByte(), p.toByte(),
    (seq ushr 24).toByte(), (seq ushr 16).toByte(), (seq ushr 8).toByte(), seq.toByte(),
    (if (last) 1 else 0).toByte()
  )

  private fun nonce(head: ByteArray): ByteArray = ByteArray(NONCE).also { System.arraycopy(head, 2, it, 0, HEAD - 2) }

  private fun key(b64: String): SecretKeySpec {
    val raw = Base64.decode(b64, Base64.DEFAULT)
    require(raw.size == 32) { "Invalid key" }
    return SecretKeySpec(raw, "AES")
  }

  companion object {
    private const val NONCE = 12
    // The X.509 SubjectPublicKeyInfo header of an Ed25519 key (RFC 8410): then the 32 raw bytes.
    private val ED25519_SPKI = byteArrayOf(0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00)
    private val ED25519 by lazy { net.i2p.crypto.eddsa.spec.EdDSANamedCurveTable.getByName("Ed25519") }
    // The same two headers for X25519 (the algorithm's last byte is 0x6e).
    private val X25519_SPKI = byteArrayOf(0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x03, 0x21, 0x00)
    private val X25519_PKCS8 = byteArrayOf(0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20)

    /** X25519(secret, public) with the platform's own code (Android 13 and later), or null. */
    private fun x25519(secret: ByteArray, theirKey: ByteArray): ByteArray? {
      if (android.os.Build.VERSION.SDK_INT < 33) return null
      if (secret.size != 32 || theirKey.size != 32) return null
      return try {
        val factory = java.security.KeyFactory.getInstance("XDH")
        val mine = factory.generatePrivate(java.security.spec.PKCS8EncodedKeySpec(X25519_PKCS8 + secret))
        val theirs = factory.generatePublic(java.security.spec.X509EncodedKeySpec(X25519_SPKI + theirKey))
        val agreement = javax.crypto.KeyAgreement.getInstance("XDH")
        agreement.init(mine)
        agreement.doPhase(theirs, true)
        val shared = agreement.generateSecret()
        if (shared.size == 32) shared else null
      } catch (e: Exception) {
        null
      } finally {
        secret.fill(0)
      }
    }
    private const val TAG_BITS = 128
    // Android's provider (Conscrypt) names it "ChaCha20/Poly1305/NoPadding" from Android 9;
    // "ChaCha20-Poly1305" is the JDK 11 alias, which only updated providers know: on Android 9
    // the alias alone meant every file was encrypted in JavaScript.
    private val STREAM_CIPHERS = arrayOf("ChaCha20/Poly1305/NoPadding", "ChaCha20-Poly1305")
    private fun streamCipher(): Cipher {
      var last: Exception? = null
      for (name in STREAM_CIPHERS) {
        try { return Cipher.getInstance(name) } catch (e: Exception) { last = e }
      }
      throw last ?: IllegalStateException("no ChaCha20-Poly1305")
    }
    private const val CHUNK = 64 * 1024
    private const val HEAD = 9
    private const val MAX_FILE = 12 * 1024 * 1024
  }
}
