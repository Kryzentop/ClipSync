import Foundation

public struct RemoteClip: Codable, Identifiable, Sendable, Equatable {
    public let id: String
    public let ciphertext: String
    public let iv: String
    public let tag: String
    public let salt: String
    public let language: String
    public let pinned: Bool
    public let device: String
    public let createdAt: String
    public let updatedAt: String

    public var encryptedPayload: EncryptedPayload {
        EncryptedPayload(ciphertext: ciphertext, iv: iv, tag: tag, salt: salt)
    }
}

public struct SyncConfig: Sendable, Equatable {
    public var serverURL: String
    public var token: String
    public var deviceName: String

    public init(serverURL: String, token: String, deviceName: String) {
        self.serverURL = serverURL
        self.token = token
        self.deviceName = deviceName
    }
}

public enum SyncClientError: Error, LocalizedError, Sendable {
    case invalidURL(String)
    case invalidResponse
    case unauthorized
    case httpError(statusCode: Int, message: String)

    public var errorDescription: String? {
        switch self {
        case .invalidURL(let url):
            return "Invalid server URL: \(url)"
        case .invalidResponse:
            return "Unexpected non-HTTP response from server."
        case .unauthorized:
            return "Unauthorized (401). Check your CLIPSYNC_TOKEN."
        case .httpError(let statusCode, let message):
            return "Server returned HTTP \(statusCode): \(message)"
        }
    }
}

private struct ClipsListResponse: Decodable {
    let clips: [RemoteClip]
}

private struct SingleClipResponse: Decodable {
    let clip: RemoteClip
}

private struct CreateClipRequest: Encodable {
    let ciphertext: String
    let iv: String
    let tag: String
    let salt: String
    let language: String
    let pinned: Bool
    let device: String
}

private struct PatchClipRequest: Encodable {
    let pinned: Bool?
    let language: String?
}

private struct ErrorBody: Decodable {
    let error: String?
    let message: String?
}

/// Async REST client communicating exclusively in encrypted payloads with the ClipSync server.
public actor SyncClient {
    private var config: SyncConfig
    private let session: URLSession

    public init(config: SyncConfig, session: URLSession = .shared) {
        self.config = config
        self.session = session
    }

    public func updateConfig(_ newConfig: SyncConfig) {
        self.config = newConfig
    }

    public func checkHealth() async throws -> Bool {
        let request = try buildRequest(path: "/api/health", method: "GET", authorized: false)
        let (_, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse else {
            throw SyncClientError.invalidResponse
        }
        return (200...299).contains(http.statusCode)
    }

    public func fetchClips() async throws -> [RemoteClip] {
        let request = try buildRequest(path: "/api/clips", method: "GET")
        let data = try await execute(request)
        let decoded = try JSONDecoder().decode(ClipsListResponse.self, from: data)
        return decoded.clips
    }

    public func createClip(
        payload: EncryptedPayload,
        language: String,
        pinned: Bool = false
    ) async throws -> RemoteClip {
        let body = CreateClipRequest(
            ciphertext: payload.ciphertext,
            iv: payload.iv,
            tag: payload.tag,
            salt: payload.salt,
            language: language,
            pinned: pinned,
            device: config.deviceName
        )
        let encoded = try JSONEncoder().encode(body)
        let request = try buildRequest(path: "/api/clips", method: "POST", body: encoded)
        let data = try await execute(request)
        let decoded = try JSONDecoder().decode(SingleClipResponse.self, from: data)
        return decoded.clip
    }

    public func updateClip(id: String, pinned: Bool? = nil, language: String? = nil) async throws -> RemoteClip {
        let body = PatchClipRequest(pinned: pinned, language: language)
        let encoded = try JSONEncoder().encode(body)
        let safeId = id.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? id
        let request = try buildRequest(path: "/api/clips/\(safeId)", method: "PATCH", body: encoded)
        let data = try await execute(request)
        let decoded = try JSONDecoder().decode(SingleClipResponse.self, from: data)
        return decoded.clip
    }

    public func deleteClip(id: String) async throws {
        let safeId = id.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? id
        let request = try buildRequest(path: "/api/clips/\(safeId)", method: "DELETE")
        _ = try await execute(request)
    }

    private func buildRequest(
        path: String,
        method: String,
        body: Data? = nil,
        authorized: Bool = true
    ) throws -> URLRequest {
        let trimmedBase = config.serverURL.trimmingCharacters(in: .whitespacesAndNewlines)
            .trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        guard let url = URL(string: "\(trimmedBase)\(path)") else {
            throw SyncClientError.invalidURL(trimmedBase)
        }

        var request = URLRequest(url: url)
        request.httpMethod = method
        request.timeoutInterval = 15

        if authorized {
            request.setValue("Bearer \(config.token)", forHTTPHeaderField: "Authorization")
        }
        if let body {
            request.httpBody = body
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        }
        return request
    }

    private func execute(_ request: URLRequest) async throws -> Data {
        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse else {
            throw SyncClientError.invalidResponse
        }
        if http.statusCode == 401 {
            throw SyncClientError.unauthorized
        }
        guard (200...299).contains(http.statusCode) else {
            let decodedErr = try? JSONDecoder().decode(ErrorBody.self, from: data)
            let msg = decodedErr?.message ?? decodedErr?.error ?? HTTPURLResponse.localizedString(forStatusCode: http.statusCode)
            throw SyncClientError.httpError(statusCode: http.statusCode, message: msg)
        }
        return data
    }
}
