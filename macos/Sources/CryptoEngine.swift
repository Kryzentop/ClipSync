import CommonCrypto
import CryptoKit
import Foundation
import Security

/// Wire-compatible encrypted clip payload shared by macOS Swift, Web Crypto, and Node.js.
public struct EncryptedPayload: Codable, Sendable, Equatable {
    public let ciphertext: String
    public let iv: String
    public let tag: String
    public let salt: String

    public init(ciphertext: String, iv: String, tag: String, salt: String) {
        self.ciphertext = ciphertext
        self.iv = iv
        self.tag = tag
        self.salt = salt
    }
}

public enum CryptoEngineError: Error, LocalizedError, Sendable {
    case emptyPassphrase
    case randomGenerationFailed(OSStatus)
    case keyDerivationFailed(Int32)
    case invalidBase64(String)
    case invalidByteLength(field: String, expected: Int, actual: Int)
    case invalidUTF8

    public var errorDescription: String? {
        switch self {
        case .emptyPassphrase:
            return "Vault passphrase must not be empty."
        case .randomGenerationFailed(let status):
            return "Failed to generate cryptographically secure random bytes (status \(status))."
        case .keyDerivationFailed(let status):
            return "PBKDF2-SHA256 key derivation failed (status \(status))."
        case .invalidBase64(let field):
            return "Field '\(field)' is not valid Base64."
        case .invalidByteLength(let field, let expected, let actual):
            return "Field '\(field)' must be \(expected) bytes, got \(actual)."
        case .invalidUTF8:
            return "Decrypted bytes are not valid UTF-8 text."
        }
    }
}

/// Zero-knowledge PBKDF2-SHA256 (100,000 iterations) + AES-256-GCM crypto engine.
public enum CryptoEngine {
    public static let pbkdf2Iterations: UInt32 = 100_000
    public static let saltLength = 16
    public static let ivLength = 12
    public static let tagLength = 16
    public static let keyLength = 32

    public static func randomBytes(count: Int) throws -> Data {
        var bytes = Data(count: count)
        let status = bytes.withUnsafeMutableBytes { rawBuffer -> OSStatus in
            guard let baseAddress = rawBuffer.baseAddress else {
                return errSecParam
            }
            return SecRandomCopyBytes(kSecRandomDefault, count, baseAddress)
        }
        guard status == errSecSuccess else {
            throw CryptoEngineError.randomGenerationFailed(status)
        }
        return bytes
    }

    public static func deriveKey(passphrase: String, salt: Data) throws -> SymmetricKey {
        guard !passphrase.isEmpty else {
            throw CryptoEngineError.emptyPassphrase
        }
        guard salt.count == saltLength else {
            throw CryptoEngineError.invalidByteLength(
                field: "salt",
                expected: saltLength,
                actual: salt.count
            )
        }

        let passphraseData = Data(passphrase.utf8)
        var derivedKey = Data(count: keyLength)

        let status: Int32 = derivedKey.withUnsafeMutableBytes { derivedRaw in
            salt.withUnsafeBytes { saltRaw in
                passphraseData.withUnsafeBytes { passRaw in
                    let passPtr = passRaw.bindMemory(to: Int8.self).baseAddress
                    let saltPtr = saltRaw.bindMemory(to: UInt8.self).baseAddress
                    let outPtr = derivedRaw.bindMemory(to: UInt8.self).baseAddress

                    return CCKeyDerivationPBKDF(
                        CCPBKDFAlgorithm(kCCPBKDF2),
                        passPtr,
                        passphraseData.count,
                        saltPtr,
                        salt.count,
                        CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
                        pbkdf2Iterations,
                        outPtr,
                        keyLength
                    )
                }
            }
        }

        guard status == kCCSuccess else {
            throw CryptoEngineError.keyDerivationFailed(status)
        }

        return SymmetricKey(data: derivedKey)
    }

    public static func encrypt(plaintext: String, passphrase: String) throws -> EncryptedPayload {
        let salt = try randomBytes(count: saltLength)
        let ivData = try randomBytes(count: ivLength)
        let key = try deriveKey(passphrase: passphrase, salt: salt)
        let nonce = try AES.GCM.Nonce(data: ivData)
        let sealed = try AES.GCM.seal(Data(plaintext.utf8), using: key, nonce: nonce)

        return EncryptedPayload(
            ciphertext: sealed.ciphertext.base64EncodedString(),
            iv: ivData.base64EncodedString(),
            tag: sealed.tag.base64EncodedString(),
            salt: salt.base64EncodedString()
        )
    }

    public static func decrypt(payload: EncryptedPayload, passphrase: String) throws -> String {
        guard let salt = Data(base64Encoded: payload.salt) else {
            throw CryptoEngineError.invalidBase64("salt")
        }
        guard let ivData = Data(base64Encoded: payload.iv) else {
            throw CryptoEngineError.invalidBase64("iv")
        }
        guard let ciphertext = Data(base64Encoded: payload.ciphertext) else {
            throw CryptoEngineError.invalidBase64("ciphertext")
        }
        guard let tag = Data(base64Encoded: payload.tag) else {
            throw CryptoEngineError.invalidBase64("tag")
        }

        guard salt.count == saltLength else {
            throw CryptoEngineError.invalidByteLength(
                field: "salt",
                expected: saltLength,
                actual: salt.count
            )
        }
        guard ivData.count == ivLength else {
            throw CryptoEngineError.invalidByteLength(
                field: "iv",
                expected: ivLength,
                actual: ivData.count
            )
        }
        guard tag.count == tagLength else {
            throw CryptoEngineError.invalidByteLength(
                field: "tag",
                expected: tagLength,
                actual: tag.count
            )
        }

        let key = try deriveKey(passphrase: passphrase, salt: salt)
        let nonce = try AES.GCM.Nonce(data: ivData)
        let sealedBox = try AES.GCM.SealedBox(nonce: nonce, ciphertext: ciphertext, tag: tag)
        let plaintextData = try AES.GCM.open(sealedBox, using: key)

        guard let text = String(data: plaintextData, encoding: .utf8) else {
            throw CryptoEngineError.invalidUTF8
        }
        return text
    }
}
