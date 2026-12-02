# Rusty blind storage

Rusty is an optional HTTP service for storing and serving immutable encrypted objects. Clients encrypt and authorize workspace history; Rusty stores opaque bytes and signs durable storage receipts. Its service key cannot decrypt objects or authorize board edits.

The deployment image also enables Tincanban's public-board publication API. Authorized clients send a selected, readable board projection for anonymous visitors. Rusty verifies the configured owner proof and signed command. Tincanban's authority package validates the submitted projection and the changes Automation may publish. Private workspace history stays encrypted. Public-board and private-storage capabilities are bound to their recorded identity and resource policies.

## Start a local service

Requirements: Rust toolchain available for the locked project dependencies.

```sh
cargo build --release --locked
./target/release/mesh-lighthouse /tmp/rusty-local 127.0.0.1:8080
```

This starts loopback HTTP with an empty CORS allowlist. Configure exact public origins only when integrating a client or hosting the service; see the [protocol and operations reference](docs/storage-protocol-and-operations.md).

Build with `cargo build --release --locked --features tincanban-publication` to
serve public boards. Use that build for an existing directory with publications
so publication ownership can participate in Identity root succession.

Set `RUSTY_HOST_IROH_RELAY=1` to run an Iroh relay beside Rusty. The relay itself
listens on loopback. Rusty serves the relay's `/ping` and WebSocket `/relay`
routes at its public origin, with browser upgrade origins taken from
`RUSTY_CORS_ORIGINS`. Production activation checks both the relay discovery
and the WebSocket upgrade on the existing Rusty address.

Alternatively, set `RUSTY_IROH_RELAY_ORIGIN` to advertise a separately running
Iroh relay using its HTTPS origin, or loopback HTTP in development. In either
case clients discover the relay through `capabilities.irohRelay`.

## Relationship to the product

Tincanban is a client of Rusty; MetaMesh handles peer identity and readable replication. Rusty does not join the board's Automerge sync, act as a board Editor, classify job submissions, fetch job pages, or process email. Storage access does not grant board access. Removing a board grant does not erase plaintext or keys already obtained; disconnecting one device does not revoke stored credentials.

## Protocol, verification, and operations

The [storage protocol and operations reference](docs/storage-protocol-and-operations.md) documents storage formats, authorization, attachment and archive handling, migrations, diagnostics, tests, and deployment behavior. Repository tests and production rollout are separate evidence.
