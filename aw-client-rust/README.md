aw-client-rust
==============

WIP: aw-client implementation in Rust

`AwClient::wait_for_start()` is asynchronous: call
`client.wait_for_start().await?` inside a Tokio runtime with networking and timers
enabled. It waits for TCP connectivity, with a ten-second total deadline covering
DNS resolution, connection attempts, and retry delays. It does not check HTTP readiness.
`blocking::AwClient::wait_for_start()?` remains synchronous.

## Native agent delivery

Build the optional `aw-agent` binary from the existing client package:
`cargo build -p aw-client-rust --features agent --bin aw-agent --locked`.
This is an explicitly invoked delivery CLI, not an automatic activity collector.
It uses the native durable API on a selected loopback port. The corresponding
engine must support `/api/v1/profile-bound/` and `X-AW-Profile-Id`.

- `profile --port <port>` discovers the durable profile identity.
- `init --queue-dir <absolute-empty-directory> --profile-id <id>` initializes
  a separate queue directory for that identity.
- `create-bucket --queue-dir <directory> --port <port> --bucket <id> --client <client> --kind <type>` explicitly creates a bucket.
- `enqueue --queue-dir <directory> --bucket <id> --request-id <id> --events <local-json-file>` commits an explicitly supplied batch of up to 16 events locally.
- `status --queue-dir <directory>` reports pending batch count and bytes.
- `flush --queue-dir <directory> --port <port>` attempts bounded FIFO delivery
  (default 16 batches, 3 attempts per batch; maximum 32 and 5 respectively).

The queue retains the exact prepared request and profile identity. It is
limited to 256 batches and 16 MiB of payloads, and removes a batch only after
the corresponding durable receipt is validated. Network errors, profile
mismatches, conflicting requests and quota exhaustion do not discard pending
data. Acknowledgement loss can be handled by replaying the same request ID.
The queue is local plaintext SQLite; choose a protected directory and do not
place it in shared or cloud-synchronized storage. The profile ID is a logical
identity, not authentication. Copying an engine database copies its identity.
Watchers, a resident supervisor, legacy profile migration and Notify/Sync/Desktop
integration are outside this delivery slice.

Native consumers can use `NativeClient::for_profile` for bounded bucket reads,
event counts/pages, read-only Query DSL, notification opt-in, and verification
of an engine with embedded WebUI. These methods require an explicitly selected
durable profile and use `/api/v1/profile-bound/` without legacy fallback.
