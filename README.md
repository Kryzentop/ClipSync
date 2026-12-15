<div align="center">
  <img src="./assets/banner.png" alt="ClipSync banner" width="100%" />
</div>
<p align="center">
  <a href="https://github.com/Kryzentop/ClipSync/actions/workflows/ci.yml"><img src="https://github.com/Kryzentop/ClipSync/actions/workflows/ci.yml/badge.svg" alt="ClipSync CI" /></a>
</p>

<div align="center">
  <a href="https://github.com/Kryzentop/ClipSync/releases/latest"><img src="https://img.shields.io/badge/Download-v1.0.0%20(macOS%20Apple%20Silicon)-238636?style=for-the-badge&logo=apple&logoColor=white" alt="Download ClipSync v1.0.0" /></a>
</div>

### Install via Homebrew

```bash
brew tap Kryzentop/tap
brew install --cask --no-quarantine clipsync
```


# ClipSync

**Zero-knowledge, end-to-end encrypted (AES-256-GCM) clipboard & developer snippets ecosystem.**

ClipSync combines a zero-dependency **TypeScript / Node.js REST API**, a **Web Crypto dark-terminal dashboard**, and a native **macOS Swift 6 menu-bar client** in a single monorepo. Every clip is encrypted client-side before leaving your device — the server only stores authenticated ciphertext blobs and **never** sees plaintext or your vault passphrase.

---

## Architecture

```text
┌────────────────────────────────────┐       ┌────────────────────────────────────┐
│  macOS Menu-Bar Client (Swift 6)   │       │  Web Dashboard (Native Web Crypto) │
│  • NSPasteboard change watcher     │       │  • Dark-terminal snippet workspace │
│  • CommonCrypto PBKDF2-SHA256      │       │  • crypto.subtle PBKDF2-SHA256     │
│  • CryptoKit AES-256-GCM           │       │  • crypto.subtle AES-256-GCM       │
│  • Keychain secret storage         │       │  • Memory / sessionStorage only    │
└──────────────────┬─────────────────┘       └─────────────────┬──────────────────┘
                   │  HTTPS + Bearer Token                     │
                   │  JSON { ciphertext, iv, tag, salt }       │
                   ▼                                           ▼
         ┌──────────────────────────────────────────────────────────────┐
         │         ClipSync REST API (TypeScript / Node.js)             │
         │  • Zero runtime deps (pure node:http / crypto / fs)          │
         │  • Timing-safe Bearer auth + per-IP rate limiting + CORS     │
         │  • Rejects plaintext fields (400 Zero-Knowledge violation)   │
         │  • Serves static Web Dashboard at /                          │
         └──────────────────────────────┬───────────────────────────────┘
                                        │ Atomic temp-file + rename
                                        ▼
                       ┌────────────────────────────────┐
                       │  Encrypted Vault (clips.json)  │
                       │  Ciphertext blobs only on disk │
                       └────────────────────────────────┘
```

---

## Cryptographic Specification

All clients (macOS Swift 6, Browser Web Crypto API, and Node.js test harness) implement the exact same wire format so clips created on any device decrypt seamlessly on every other device:

| Parameter | Value |
| --- | --- |
| **Key Derivation (KDF)** | `PBKDF2-HMAC-SHA256`, **100,000 iterations** |
| **Salt** | **16 bytes** (128-bit) CSPRNG per clip (`SecRandomCopyBytes` / `crypto.getRandomValues`) |
| **Symmetric Cipher** | **AES-256-GCM** (256-bit derived key) |
| **IV / Nonce** | **12 bytes** (96-bit) CSPRNG per clip |
| **Authentication Tag** | **16 bytes** (128-bit GCM auth tag, rejects any tampering) |
| **Encoding** | Standard Base64 JSON fields: `{ "ciphertext", "iv", "tag", "salt" }` |

---

## Repository Structure

```text
ClipSync/
├── server/
│   ├── src/
│   │   ├── store.ts          # Atomic file-backed encrypted clip store
│   │   ├── server.ts         # Zero-knowledge REST API + static web server
│   │   └── index.ts          # CLI entrypoint (default PORT=8787)
│   ├── test/
│   │   └── clipsync.test.mjs # node --test crypto, CRUD, auth & zero-knowledge suite
│   ├── package.json
│   └── tsconfig.json
├── web/
│   ├── index.html            # Zero-build Web Crypto dashboard
│   ├── styles.css            # Dark-terminal UI styles
│   └── app.js                # PBKDF2 + AES-256-GCM Web Crypto client
├── macos/
│   ├── Sources/
│   │   ├── CryptoEngine.swift # CommonCrypto PBKDF2-SHA256 + CryptoKit AES-256-GCM
│   │   ├── SyncClient.swift   # Async URLSession REST client
│   │   └── ClipSyncApp.swift  # NSStatusItem + SwiftUI popover + NSPasteboard watcher
│   ├── Resources/Info.plist   # LSUIElement menu-bar bundle metadata
│   └── build.sh               # Compiles macos/build/ClipSync.app with Swift 6
├── Dockerfile
├── docker-compose.yml
└── LICENSE
```

---

## Quick Start

### 1. Run the Server & Web Dashboard Locally

```bash
cd server
npm install
npm run build
CLIPSYNC_TOKEN="replace-with-your-secret-api-token" npm start
```

Open **http://localhost:8787** in your browser:
1. Enter your `CLIPSYNC_TOKEN` (authenticates API requests).
2. Enter your local **Vault Passphrase** (used only in-browser via Web Crypto — never sent to the server).
3. Start encrypting, searching, pinning, and copying clips!

> If `CLIPSYNC_TOKEN` is omitted, the server generates an ephemeral cryptographically random token on startup and prints it to stdout.

### 2. Self-Host with Docker (1 Command)

```bash
CLIPSYNC_TOKEN="replace-with-your-secret-api-token" docker compose up -d --build
```

The server + Web Dashboard will be available at `http://localhost:8787`, with encrypted clips persisted in the `clipsync_data` Docker volume.

### 3. Build & Run the Native macOS Menu-Bar Client (Swift 6)

Requires macOS 14+ and Xcode Command Line Tools (`swiftc`).

```bash
cd macos
zsh build.sh
open build/ClipSync.app
```

Click the lock icon in your macOS menu bar, open Settings (gear icon), and enter:
- **Server URL** (e.g. `http://localhost:8787`)
- **Bearer API Token** (`CLIPSYNC_TOKEN`)
- **Vault Passphrase** (same passphrase used in the Web Dashboard)

When auto-sync is toggled on, ClipSync watches `NSPasteboard.general.changeCount`, automatically detects the language (`swift`, `ts`, `python`, `bash`, `sql`, `json`, `text`), encrypts new clipboard entries locally with AES-256-GCM, and syncs them to your server. Click any clip in the popover to copy it right back to your Mac clipboard.

---

## REST API Reference

All `/api/clips*` endpoints require `Authorization: Bearer <CLIPSYNC_TOKEN>`.

| Method | Endpoint | Description |
| --- | --- | --- |
| `GET` | `/api/health` | Public health check (`zeroKnowledge: true`, clip count) |
| `GET` | `/api/clips` | List encrypted clips (supports `?language=`, `?pinned=true`, `?limit=`) |
| `POST` | `/api/clips` | Store a client-encrypted clip (`ciphertext`, `iv`, `tag`, `salt`, `language`, `pinned`, `device`) |
| `PATCH` | `/api/clips/:id` | Update `pinned`, `language`, `device`, or re-encrypted blob fields |
| `DELETE` | `/api/clips/:id` | Permanently delete an encrypted clip |

---

## Running Tests

```bash
cd server
npm run build
npm test
```

The test suite verifies:
- `PBKDF2-SHA256` + `AES-256-GCM` cross-runtime interoperability (Node `crypto` ↔ Web Crypto API)
- GCM authentication tag & ciphertext tamper detection
- Full CRUD API lifecycle (`POST`, `GET`, `PATCH`, `DELETE`)
- Bearer token authentication (`401` rejection) and per-IP rate limiting (`429`)
- Zero-knowledge disk assertion verifying plaintext & passphrase never hit disk

---

## License

MIT © 2026 Edgar / Kryzentop
