# WebGNZ (GriWeNz)

[![Binder](https://mybinder.org/badge_logo.svg)](https://mybinder.org/v2/gh/akshaylabs/WebGNZ/main?urlpath=proxy/8080/)

**Zero-Trust P2P file-sharing web app** built with **WebRTC**, **gRPC-Web (Proto3)**, **STUN/TURN NAT traversal**, and **defense-in-depth Zero-Trust security** — with **zero runtime npm dependencies** (`Node.js >= 20` + native browser `WebCrypto` / `WebRTC`).

## Architecture

| Layer | Implementation | Location |
|---|---|---|
| **gRPC Contract** | Proto3 `SignalingService` (unary + server-streaming `SubscribeSignals`) | [`proto/signaling.proto`](proto/signaling.proto) |
| **Protobuf & gRPC-Web Codec** | Shared Proto3 wire codec + `application/grpc-web+proto` frame parser | [`src/shared/`](src/shared/) |
| **Signaling & ZTA Authority** | Room capability tokens, ECDSA signal verification, TURN HMAC credential minting | [`src/server/`](src/server/) |
| **WebRTC + E2EE Client** | `RTCDataChannel` chunked transfer with `AES-256-GCM`, ECDH+HKDF SAS gate, NAT telemetry | [`src/client/`](src/client/) |
| **NAT Traversal (TURN)** | `coturn` `use-auth-secret` configuration & Docker Compose | [`infra/coturn/`](infra/coturn/) |

## Zero-Trust Security Model

1. **Zero implicit trust in the server or network:** Every browser session generates an ephemeral **ECDSA P-256** identity keypair and **ECDH P-256** keypair via `WebCrypto`.
2. **Short-lived scoped capabilities:** The signaling server issues HMAC-SHA256 bearer tokens scoped to `(roomId, peerId, role, exp)`.
3. **Invite secret stays out of server URLs:** The invite secret lives in the URL `#fragment` (`#room=...&secret=...`), and only its SHA-256 verifier is checked on `JoinRoom`.
4. **Signed & replay-protected signaling:** Every SDP Offer/Answer and ICE candidate is ECDSA-signed with a monotonic sequence number and nonce, verified by **both** the relay and the receiving peer.
5. **E2E chunk encryption + SAS gate:** Peers derive a shared `AES-256-GCM` key and a 6-digit + 3-word **Short Authentication String (SAS)** via `ECDH + HKDF-SHA256`. Transfers remain locked until you explicitly verify the SAS and approve incoming file offers, and each received file is verified against its `SHA-256` digest.

## Quick Start

```powershell
# Run the server (zero npm install needed)
node src/server/index.mjs
```

Open `http://127.0.0.1:8080` in two browser tabs (or two devices on the network if `HOST=0.0.0.0`), create a room in Tab 1, open the copied invite link in Tab 2, verify the matching SAS code on both sides, and transfer files directly peer-to-peer.

### Launch on MyBinder

Launch an interactive cloud session directly from GitHub via [MyBinder](https://mybinder.org/v2/gh/akshaylabs/WebGNZ/main?urlpath=proxy/8080/):

```text
https://mybinder.org/v2/gh/akshaylabs/WebGNZ/main?urlpath=proxy/8080/
```

> **Note on Binder sessions:** Every visit to the launch URL above starts an isolated container with its own in-memory signaling server. To pair with a friend, first launch a Binder session, create a room, and share the **copied invite link** shown inside that running app (it preserves your live `/proxy/8080/` URL and session `?token=...`) rather than the generic `mybinder.org/v2/...` launch URL.

### Run Tests

```powershell
node --test tests/*.test.mjs
```

### Enable Local STUN/TURN (`coturn`)

```powershell
docker compose up
```
