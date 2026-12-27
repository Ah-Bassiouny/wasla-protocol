import ExpoModulesCore
import CryptoKit
import Foundation

/// AES-256-GCM for photos and voice notes stored on this phone.
/// Format (same as Android and the JavaScript fallback): nonce(12) || ciphertext || tag(16).
/// Runs off the main thread; a photo takes a few milliseconds.
public class WaslaCryptoModule: Module {
  struct CryptoFailure: LocalizedError {
    let errorDescription: String?
  }

  public func definition() -> ModuleDefinition {
    Name("WaslaCrypto")

    AsyncFunction("sealBase64") { (keyB64: String, dataB64: String) throws -> String in
      let key = try Self.key(keyB64)
      guard let data = Data(base64Encoded: dataB64, options: .ignoreUnknownCharacters) else {
        throw CryptoFailure(errorDescription: "Invalid data")
      }
      let box = try AES.GCM.seal(data, using: key)
      guard let combined = box.combined else { throw CryptoFailure(errorDescription: "Seal failed") }
      return combined.base64EncodedString()
    }

    AsyncFunction("openBase64") { (keyB64: String, sealedB64: String) throws -> String in
      let key = try Self.key(keyB64)
      guard let sealed = Data(base64Encoded: sealedB64, options: .ignoreUnknownCharacters) else {
        throw CryptoFailure(errorDescription: "Invalid data")
      }
      let box = try AES.GCM.SealedBox(combined: sealed)
      return try AES.GCM.open(box, using: key).base64EncodedString()
    }

    /// SHA-256 (lowercase hex) of a text's UTF-8 bytes: a group file's fingerprint
    /// (GroupState.mediaHash), slow in JavaScript for a big file.
    AsyncFunction("sha256Text") { (text: String) -> String in
      return SHA256.hash(data: Data(text.utf8)).map { String(format: "%02x", $0) }.joined()
    }

    // Ed25519: is sig a signature of msg by pub (all base64)? Synchronous, so the JavaScript
    // callers stay as they are (services/crypto/ed25519.js). CryptoKit verifies strictly
    // (RFC 8032): never used where every phone must agree, such as the group ledger.
    // nil = not decodable here (JavaScript checks). THIS SWIFT HAS NEVER RUN.
    Function("ed25519Verify") { (msgB64: String, sigB64: String, pubB64: String) -> Bool? in
      guard let msg = Data(base64Encoded: msgB64), let sig = Data(base64Encoded: sigB64), let pub = Data(base64Encoded: pubB64) else { return nil }
      if pub.count != 32 || sig.count != 64 { return false }
      guard let key = try? Curve25519.Signing.PublicKey(rawRepresentation: pub) else { return false }
      return key.isValidSignature(sig, for: msg)
    }

    // Ed25519: sign msg with the key made from a 32-byte seed (all base64). Synchronous. A signature in
    // JavaScript took 150 to 340 ms, and one is made at every sign-in, handshake and sealed push.
    // CryptoKit's signatures are randomized: valid for every checker, but not the bytes tweetnacl
    // would make, and two of the same message differ. nil = JavaScript signs (services/crypto/ed25519.js).
    // THIS SWIFT HAS NEVER RUN.
    Function("ed25519Sign") { (msgB64: String, seedB64: String) -> String? in
      guard let msg = Data(base64Encoded: msgB64), let seed = Data(base64Encoded: seedB64), seed.count == 32 else { return nil }
      guard let key = try? Curve25519.Signing.PrivateKey(rawRepresentation: seed) else { return nil }
      guard let sig = try? key.signature(for: msg), sig.count == 64 else { return nil }
      return sig.base64EncodedString()
    }

    // X25519: the shared secret of our secret key and their public key (32 raw bytes each, base64), as
    // nacl.scalarMult gives it. nil = refused here (a degenerate key): JavaScript computes it
    // (services/crypto/x25519.js) and its callers refuse an all-zero result as before. NEVER RUN.
    Function("x25519") { (secretB64: String, publicB64: String) -> String? in
      guard let secret = Data(base64Encoded: secretB64), let pub = Data(base64Encoded: publicB64), secret.count == 32, pub.count == 32 else { return nil }
      guard let mine = try? Curve25519.KeyAgreement.PrivateKey(rawRepresentation: secret),
            let theirs = try? Curve25519.KeyAgreement.PublicKey(rawRepresentation: pub),
            let shared = try? mine.sharedSecretFromKeyAgreement(with: theirs) else { return nil }
      let bytes = shared.withUnsafeBytes { Data($0) }
      return bytes.count == 32 ? bytes.base64EncodedString() : nil
    }

    // X25519: the public key of a secret key. NEVER RUN.
    Function("x25519Public") { (secretB64: String) -> String? in
      guard let secret = Data(base64Encoded: secretB64), secret.count == 32 else { return nil }
      guard let mine = try? Curve25519.KeyAgreement.PrivateKey(rawRepresentation: secret) else { return nil }
      return mine.publicKey.rawRepresentation.base64EncodedString()
    }

    // X-Wing encapsulation (draft-connolly-cfrg-xwing-kem, as @noble/post-quantum builds it) to a
    // 1,216-byte public key: { ct, ss } in base64, or nil (before iOS 26 CryptoKit has no ML-KEM:
    // JavaScript then). services/crypto/PqKeys.js checks one against JavaScript's decapsulation before
    // it uses any. NEVER BUILT (13 Dec 2026).
    Function("xwingEncap") { (pkB64: String) -> [String: String]? in
      guard #available(iOS 26.0, *) else { return nil }
      guard let pk = Data(base64Encoded: pkB64), pk.count == 1216 else { return nil }
      let pkM = pk.prefix(1184)
      let pkX = pk.suffix(32)
      guard let kemKey = try? MLKEM768.PublicKey(rawRepresentation: pkM),
            let kem = try? kemKey.encapsulate(),
            let theirs = try? Curve25519.KeyAgreement.PublicKey(rawRepresentation: pkX) else { return nil }
      let eph = Curve25519.KeyAgreement.PrivateKey()
      guard let shared = try? eph.sharedSecretFromKeyAgreement(with: theirs) else { return nil }
      let ssM = kem.sharedSecret.withUnsafeBytes { Data($0) }
      let ssX = shared.withUnsafeBytes { Data($0) }
      let ctX = eph.publicKey.rawRepresentation
      guard ssM.count == 32, ssX.count == 32, kem.encapsulated.count == 1088 else { return nil }
      var combined = ssM
      combined.append(ssX)
      combined.append(ctX)
      combined.append(Data(pkX))
      combined.append(Data([0x5C, 0x2E, 0x2F, 0x2F, 0x5E, 0x5C]))
      let ss = Data(SHA3_256.hash(data: combined))
      var ct = Data(kem.encapsulated)
      ct.append(ctX)
      return ["ct": ct.base64EncodedString(), "ss": ss.base64EncodedString()]
    }

    // X-Wing decapsulation (18 Dec 2026), the same lines as the notification extension's
    // VaultReader.xwingDecap and WaslaCallPush.xwingDecap: the 1,120-byte ciphertext, the 64-byte
    // ML-KEM seed and the 32-byte X25519 scalar (PqKeys.extensionPartsFrom), all base64: the 32-byte
    // secret in base64, or nil (before iOS 26: JavaScript then). PqKeys.js checks it against a fixed
    // case before it uses any. NEVER BUILT (18 Dec 2026).
    Function("xwingDecap") { (ctB64: String, mlkemB64: String, xB64: String) -> String? in
      guard #available(iOS 26.0, *) else { return nil }
      guard let ct = Data(base64Encoded: ctB64), ct.count == 1120,
            let mlkemSeed = Data(base64Encoded: mlkemB64), mlkemSeed.count == 64,
            let xScalar = Data(base64Encoded: xB64), xScalar.count == 32,
            let kem = try? MLKEM768.PrivateKey(seedRepresentation: mlkemSeed, publicKey: nil),
            let ssM = try? kem.decapsulate(ct.prefix(1088)),
            let xKey = try? Curve25519.KeyAgreement.PrivateKey(rawRepresentation: xScalar),
            let ephX = try? Curve25519.KeyAgreement.PublicKey(rawRepresentation: ct.suffix(32)),
            let ssX = try? xKey.sharedSecretFromKeyAgreement(with: ephX) else { return nil }
      var combined = ssM.withUnsafeBytes { Data($0) }
      combined.append(ssX.withUnsafeBytes { Data($0) })
      combined.append(ct.suffix(32))
      combined.append(xKey.publicKey.rawRepresentation)
      combined.append(Data([0x5C, 0x2E, 0x2F, 0x2F, 0x5E, 0x5C]))
      return Data(SHA3_256.hash(data: combined)).base64EncodedString()
    }

    // ─── Files fetched phone to phone (services/transport/FileStream.js, protocol 2) ───
    // The same bytes the JavaScript code makes, but off its thread: a 10 MB video
    // froze the app for many seconds there. A piece on the wire:
    //   ['W'][2][item k][part p][seq: uint32 big-endian][1 = last] ‖ ChaCha20-Poly1305(ciphertext ‖ tag)
    // with the 9-byte header as associated data and its last 7 bytes (then 5 zeros) as nonce.

    /// The file as encrypted pieces (base64 each), with its size and SHA-256.
    AsyncFunction("streamSeal") { (keyB64: String, k: Int, p: Int, dataB64: String) throws -> [String: Any] in
      let key = try Self.key(keyB64)
      guard let data = Data(base64Encoded: dataB64, options: .ignoreUnknownCharacters) else {
        throw CryptoFailure(errorDescription: "Invalid data")
      }
      let count = max(1, (data.count + Self.chunk - 1) / Self.chunk)
      var pieces: [String] = []
      pieces.reserveCapacity(count)
      for seq in 0..<count {
        let head = Self.header(k, p, seq, seq == count - 1)
        let from = min(data.count, seq * Self.chunk)
        let to = min(data.count, from + Self.chunk)
        let part = data.subdata(in: from..<to)
        let box = try ChaChaPoly.seal(part, using: key, nonce: try ChaChaPoly.Nonce(data: Self.nonce(head)), authenticating: head)
        var frame = head
        frame.append(box.ciphertext)
        frame.append(box.tag)
        pieces.append(frame.base64EncodedString())
      }
      let hash = Data(SHA256.hash(data: data)).base64EncodedString()
      return ["h": hash, "size": data.count, "pieces": pieces]
    }

    /// The file (base64) from its pieces, or an error: a piece out of place or altered, or the wrong SHA-256.
    AsyncFunction("streamOpen") { (keyB64: String, p: Int, size: Int, hashB64: String, pieces: [String]) throws -> String in
      let key = try Self.key(keyB64)
      guard size >= 0, size <= Self.maxFile else { throw CryptoFailure(errorDescription: "Invalid size") }
      let count = max(1, (size + Self.chunk - 1) / Self.chunk)
      guard pieces.count == count else { throw CryptoFailure(errorDescription: "Pieces missing") }
      var out = Data()
      out.reserveCapacity(size)
      for seq in 0..<count {
        guard let frame = Data(base64Encoded: pieces[seq], options: .ignoreUnknownCharacters),
              frame.count > Self.head + 16, frame.count <= Self.head + Self.chunk + 16 else {
          throw CryptoFailure(errorDescription: "Invalid piece")
        }
        let head = frame.subdata(in: 0..<Self.head)
        // Its own header must say this place: the header is the nonce, so a moved piece would still open.
        guard head == Self.header(Int(head[2]), p, seq, seq == count - 1) else {
          throw CryptoFailure(errorDescription: "Piece out of place")
        }
        let box = try ChaChaPoly.SealedBox(
          nonce: try ChaChaPoly.Nonce(data: Self.nonce(head)),
          ciphertext: frame.subdata(in: Self.head..<(frame.count - 16)),
          tag: frame.subdata(in: (frame.count - 16)..<frame.count)
        )
        let plain = try ChaChaPoly.open(box, using: key, authenticating: head)
        guard out.count + plain.count <= size else { throw CryptoFailure(errorDescription: "Too long") }
        out.append(plain)
      }
      guard out.count == size else { throw CryptoFailure(errorDescription: "Too short") }
      guard let want = Data(base64Encoded: hashB64), want.count == 32 else {
        throw CryptoFailure(errorDescription: "Invalid hash")
      }
      let got = Data(SHA256.hash(data: out))
      var diff: UInt8 = 0
      for i in 0..<32 { diff |= got[i] ^ want[i] }
      guard diff == 0 else { throw CryptoFailure(errorDescription: "Wrong file") }
      return out.base64EncodedString()
    }
  }

  private static let chunk = 64 * 1024
  private static let head = 9
  private static let maxFile = 12 * 1024 * 1024

  private static func header(_ k: Int, _ p: Int, _ seq: Int, _ last: Bool) -> Data {
    // One plain assignment per byte: a long mixed literal can be slow for the compiler to type-check.
    var bytes = [UInt8](repeating: 0, count: 9)
    bytes[0] = 0x57
    bytes[1] = 2
    bytes[2] = UInt8(truncatingIfNeeded: k)
    bytes[3] = UInt8(truncatingIfNeeded: p)
    bytes[4] = UInt8(truncatingIfNeeded: seq >> 24)
    bytes[5] = UInt8(truncatingIfNeeded: seq >> 16)
    bytes[6] = UInt8(truncatingIfNeeded: seq >> 8)
    bytes[7] = UInt8(truncatingIfNeeded: seq)
    bytes[8] = last ? 1 : 0
    return Data(bytes)
  }

  private static func nonce(_ head: Data) -> Data {
    var value = Data(count: 12)
    value.replaceSubrange(0..<7, with: head.subdata(in: 2..<9))
    return value
  }

  private static func key(_ b64: String) throws -> SymmetricKey {
    guard let raw = Data(base64Encoded: b64), raw.count == 32 else {
      throw CryptoFailure(errorDescription: "Invalid key")
    }
    return SymmetricKey(data: raw)
  }
}
