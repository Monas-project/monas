<p align="center">
  <img src="assets/logo.png" alt="Monas" width="480">
</p>

<p align="center">
  <strong>A decentralized protocol for user-owned, encrypted, versioned content.</strong>
</p>

<p align="center">
  <a href="https://github.com/Monas-project/monas/actions/workflows/ci.yml"><img src="https://github.com/Monas-project/monas/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-BSL--1.0-blue.svg" alt="License: BSL-1.0"></a>
</p>

---

## What is Monas?

Monas is a distributed protocol, and its reference implementation, for **data sovereignty**. It defines how a single piece of content is encrypted, stored, versioned and shared, so that applications can be built on top of it without ever holding users' plaintext or keys.

> **Monas guarantees the consistency and authenticity of state while letting users decide, explicitly, which data they connect to which applications and people.**

Every piece of content in Monas is:

- **Encrypted** on the client with its own Content Encryption Key (CEK). Plaintext and keys never leave the user's device.
- **Stored** through a pluggable storage layer (local disk, IPFS, Google Drive, OneDrive, …) as ciphertext only.
- **Managed by its own Content Network**: a set of state nodes, chosen by XOR distance on a Kademlia DHT, that replicate its version history as a CRDT.

End users are not expected to use Monas directly. They interact with applications built on the Monas protocol.

## Features

- **Client-side encryption**: AES-256-GCM per content, with a fresh CEK per file.
- **Content addressing**: SHA-256 CIDs make content verifiable and independent of where it is stored.
- **Key-based sharing**: access is granted by wrapping the CEK for the recipient with HPKE ([RFC 9180](https://www.rfc-editor.org/rfc/rfc9180)), in sender-authenticated mode.
- **Revocation**: revoking access rotates the CEK, re-encrypts the content and invalidates previously issued write tokens.
- **Capability-based authorization**: owner-signed JWT capabilities plus per-request proof-of-possession signatures, with replay protection for mutations.
- **Self-certifying identities**: P-256 / secp256k1 public keys embedded in the identifier, with no external key registry.
- **P2P state replication**: libp2p (Kademlia, Gossipsub, Request-Response, mDNS) and [crsl-lib](https://github.com/Monas-project/crsl-lib), a CID-native DAG CRDT.
- **State nodes never see plaintext**: they hold only CIDs, version history, Content Network membership and access policy.

## Architecture

Applications use Monas through the SDK or the gateway's HTTP API. On the client side, `monas-account` manages keys and signatures, and `monas-content` encrypts content and handles sharing. The client then sends the encrypted data to storage through `monas-filesync`, and sends the operation, identified by its CID, to the state nodes.

The state node and the storage layer do not depend on each other. The client drives every operation and talks to each over its own channel, and the CID is the only thing they share.

See [`docs/design.md`](docs/design.md) for the full design, including the security model and CRDT merge rules (written in Japanese).

## Repository layout

| Path | Description |
|------|-------------|
| [`monas-account`](monas-account) | Key pair management (P-256 / K-256), signing and self-certifying identities |
| [`monas-content`](monas-content) | Content encryption, CID generation, HPKE key sharing and re-encryption |
| [`monas-state-node`](monas-state-node) | P2P state node: Content Networks, CRDT sync, authentication and authorization |
| [`monas-filesync`](monas-filesync) | Storage abstraction over local disk, IPFS, Google Drive and OneDrive |
| [`monas-event-manager`](monas-event-manager) | Async, type-safe event bus with retries and dead-letter queues |
| [`monas-sdk`](monas-sdk) | High-level Rust SDK (`MonasController`) tying the components together |
| [`monas-gateway`](monas-gateway) | HTTP server that exposes the SDK |
| [`example-ui`](example-ui) | "Monas Drive", a React demo app on top of the gateway |
| [`sdk/monas-kotlin`](sdk/monas-kotlin) | Kotlin SDK (experimental) |
| [`wasm-module-proto`](wasm-module-proto) | WebAssembly module prototype |
| [`docs`](docs) | Design documents |

## Getting started

### Prerequisites

- [Rust](https://rustup.rs/) 1.87 or later (the version CI uses)
- [Node.js](https://nodejs.org/) and npm, for the example UI
- `jq`, for the state node's end-to-end script

### Build

```bash
git clone https://github.com/Monas-project/monas.git
cd monas
cargo build --workspace
```

### Run locally

Start a state node and the gateway in two terminals:

```bash
# terminal 1: state node on 127.0.0.1:8080
make state-node-run

# terminal 2: gateway on 127.0.0.1:3000
make gateway-run
```

Check that the gateway is up:

```bash
curl http://127.0.0.1:3000/health
```

The gateway reads these environment variables:

| Variable | Default | Description |
|----------|---------|-------------|
| `MONAS_API_PORT` | `3000` | Port the gateway listens on |
| `MONAS_STATE_NODE_URL` | `http://127.0.0.1:8080` | State node to talk to |
| `MONAS_PERSISTENCE_DIR` | *(unset)* | Where to store the signing key, CEKs and shares. If unset, they are kept in memory and lost on restart. |

To run a multi-node network, or to run the state node in Docker, see [`monas-state-node/README.md`](monas-state-node/README.md).

### Try the example UI

With the state node and gateway running:

```bash
cd example-ui
npm install
npm run dev   # http://localhost:5173
```

The UI lets you create, edit, share, revoke and delete files. A live panel shows the protocol steps behind each action. See [`example-ui/README.md`](example-ui/README.md) for details.

## Gateway API

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/health` | Health check |
| `POST` | `/keypair` | Generate a key pair |
| `POST` | `/account` | Create the signing account |
| `POST` | `/content` | Create content |
| `GET` / `PUT` / `DELETE` | `/content/{id}` | Read, update or delete content |
| `POST` | `/share` | Share content with a recipient |
| `POST` | `/share/revoke` | Revoke a recipient's access |
| `POST` | `/share/permission` | Change a recipient's permission |
| `POST` | `/share/decrypt` | Decrypt content shared with you |
| `PUT` | `/share/content/{id}` | Update shared content (requires write permission) |
| `POST` | `/state/latest-version` | Get the latest version from the state node |
| `POST` | `/state/history` | Get version history |
| `POST` | `/state/read` | Read content from the state node |
| `POST` | `/state/pull` | Pull content from the state node |
| `POST` | `/state/verify-integrity` | Verify content integrity |

## Development

These are the checks CI runs:

```bash
cargo fmt --check
cargo clippy --workspace --all-targets --no-deps -- --deny warnings
cargo test --workspace

# end-to-end smoke test on a 4-node libp2p mesh
cd monas-state-node && ./scripts/ci-e2e.sh
```

Building the Kotlin SDK also needs the WASI target:

```bash
rustup target add wasm32-wasip1
```

## Contributing

Contributions are welcome. Please open an issue to discuss significant changes before submitting a pull request, and make sure the checks above pass. Pull requests follow the [template](.github/pull_request_template.md).

## License

Monas is licensed under the [Boost Software License 1.0](LICENSE).
