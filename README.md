# object-store-gcs

Standalone, pure-Crystal Google Cloud Storage (GCS) `ObjectStore` driver built on [`object-store`](https://github.com/object-store-cr/object-store) with zero external runtime dependencies beyond OpenSSL.

Exposes `ObjectStore::GCSObjectStore` along with the short alias `ObjectStore::GCS`.

## Features

- **Pluggable GCS Authentication (`GCSCredentialsProvider`):**
  - `ServiceAccountGCSCredentialsProvider`: pure-OpenSSL RSA-SHA256 (RS256) JWT assertion signing and OAuth2 token exchange (`urn:ietf:params:oauth:grant-type:jwt-bearer`) from a JSON key file (`.from_file`), JSON string (`.from_json`), or explicit credentials, with proactive thread-safe single-flight token refresh.
  - `MetadataServerGCSCredentialsProvider`: GCE / GKE Workload Identity metadata server (`Metadata-Flavor: Google`) with automatic refresh.
  - `StaticGCSCredentialsProvider`: static OAuth2 Bearer token with optional expiry.
  - `AnonymousGCSCredentialsProvider`: unauthenticated access for public buckets and local emulators (`fake-gcs-server`).
  - `GCSCredentialsProviderChain`: automatic credential discovery (`GCS_ACCESS_TOKEN`, `GOOGLE_APPLICATION_CREDENTIALS`, `GCS_EMULATOR_HOST` / `STORAGE_EMULATOR_HOST`, GCE/GKE metadata server).
- **Full `ObjectStore` Support:**
  - `get`, `get_if_exists`, `get_opts` (`If-Match` -> `PreconditionFailedError`, `If-None-Match` -> `NotModifiedError`), `get_range`, and streaming seekable `RangeReadIO` via `open_read` / `open_read_io`.
  - `head`, `head_size`, and `exists?` via GCS JSON object metadata (`size`, `etag`, `generation`, `updated`).
  - Atomic conditional writes via `put_if_absent` and `put_opts` (`PutMode::Create` -> `ifGenerationMatch=0`, `PutMode.update(...)` -> `ifGenerationMatch` for numeric generations or `If-Match` for ETags).
  - Paginated `list` and `list_with_delimiter` via the GCS JSON Objects API with a fast streaming UTF-8 JSON scanner.
  - `delete`, concurrent `delete_many` (up to 16 fibers), native server-side rewrite `copy` / `copy_if_not_exists`, and `rename`.
  - Streaming resumable uploads (`uploadType=resumable` with `Content-Range` chunking and `DELETE` abort on failure) via `put_multipart` and `open_write`.
  - Pooled keep-alive `HTTP::Client` connections with connect/read/write timeouts, automatic 401 token invalidation + retry, and exponential backoff + jitter retries on 408/429/5xx and transient network errors.
  - `GCSObjectStore.from_uri("gs://bucket/prefix")` constructor helper and `ObjectStore::Registry` (`gs://`) integration.

## Installation

Add this to your application's `shard.yml`:

```yaml
dependencies:
  object-store-gcs:
    github: object-store-cr/object-store-gcs
    version: ~> 1.0.0
```

Then run `shards install`.

**Native prerequisites:** OpenSSL (`libssl` / `libcrypto`).

## Quick Start

`ObjectStore::GCS` is a convenience alias for `ObjectStore::GCSObjectStore`:

```crystal
require "object-store-gcs"

# Construct from a gs:// URI (uses default credential discovery)
store = ObjectStore::GCS.from_uri("gs://analytics-lake/warehouse")
begin
  store.put("demo/hello.txt", "hello from object-store-gcs".to_slice)
  puts String.new(store.get("demo/hello.txt"))
ensure
  store.close
end
```

You can also construct the store directly with `ObjectStore::GCS.new` (or `ObjectStore::GCSObjectStore.new`):

```crystal
require "object-store-gcs"

store = ObjectStore::GCS.new(
  bucket: "analytics-lake",
  prefix: "warehouse",
)
```

## Configuration (`GCSObjectStore.new` / `GCS.new`)

Both `GCSObjectStore.new` and `GCSObjectStore.from_uri` accept the following options:

| Parameter | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `bucket` | `String` | *(required)* | GCS bucket name (must be non-empty; parsed from URI host in `from_uri`). |
| `prefix` | `String` | `""` | Optional key prefix applied to all object paths (leading/trailing `/` stripped; parsed from URI path in `from_uri`). |
| `endpoint` | `String?` | `nil` | Custom GCS JSON API base URL. When `nil`, resolves from `GCS_EMULATOR_HOST`, then `STORAGE_EMULATOR_HOST`, then `https://storage.googleapis.com`. |
| `credentials_provider` | `GCSCredentialsProvider?` | `nil` | Custom credential provider. When `nil`, uses `GCSCredentialsProviderChain.default`. |
| `connect_timeout` | `Time::Span` | `10.seconds` | TCP/TLS connect timeout (`DEFAULT_CONNECT_TIMEOUT`). |
| `read_timeout` | `Time::Span` | `60.seconds` | HTTP response read timeout (`DEFAULT_READ_TIMEOUT`). |
| `write_timeout` | `Time::Span` | `60.seconds` | HTTP request write timeout (`DEFAULT_WRITE_TIMEOUT`). |
| `max_pool_size` | `Int32` | `32` | Maximum idle keep-alive connections cached in the pool (`DEFAULT_MAX_POOL_SIZE`). |
| `max_active_connections` | `Int32` | `64` | Maximum concurrent checked-out HTTP connections (`DEFAULT_MAX_ACTIVE_CONNECTIONS`). |
| `max_retries` | `Int32` | `4` | Maximum retry attempts on 408/429/5xx and transient network/TLS errors (`DEFAULT_MAX_RETRIES`). |
| `base_backoff_ms` | `Int32` | `100` | Base exponential backoff delay in milliseconds, with jitter capped at 30,000 ms (`DEFAULT_BASE_BACKOFF_MS`). |
| `multipart_threshold` | `Int64` | `16 MiB` (`16_777_216`) | Payload size threshold at which `put`, `put_if_absent`, and `open_write` switch from single-shot media upload to resumable upload (`DEFAULT_MULTIPART_THRESHOLD`). |
| `multipart_chunk_size` | `Int64` | `8 MiB` (`8_388_608`) | Resumable upload chunk size in bytes; should be a multiple of GCS's 256 KiB upload quantum (`DEFAULT_MULTIPART_CHUNK_SIZE`). |
| `use_tls` | `Bool?` | `nil` | Explicitly enable (`true`) or disable (`false`) TLS; when `nil`, inferred from the resolved endpoint URI scheme (defaults to `https`). |
| `tls_context` | `OpenSSL::SSL::Context::Client?` | `nil` | Custom OpenSSL client context used when TLS is enabled. |
| `ca_certificates_path` | `String?` | `nil` | Path to a custom CA certificate bundle file or certificate directory applied to the TLS context. |
| `range_chunk_size` | `Int32` | `256 KiB` (`262_144`) | Read-ahead chunk size for `RangeReadIO` (`RangeReadIO::DEFAULT_CHUNK_SIZE`). |
| `range_max_cached_chunks` | `Int32` | `16` | Maximum cached chunks per `RangeReadIO` instance (`RangeReadIO::DEFAULT_MAX_CACHED_CHUNKS`, 4 MiB default). |

```crystal
require "object-store-gcs"

store = ObjectStore::GCS.new(
  bucket: "analytics-lake",
  prefix: "bronze/events",
  credentials_provider: ObjectStore::ServiceAccountGCSCredentialsProvider.from_file("/etc/gcp/sa.json"),
  connect_timeout: 5.seconds,
  read_timeout: 30.seconds,
  write_timeout: 30.seconds,
  max_pool_size: 16,
  max_active_connections: 32,
  max_retries: 5,
  base_backoff_ms: 200,
  multipart_threshold: 8_i64 * 1024 * 1024,
  multipart_chunk_size: 4_i64 * 1024 * 1024,
  ca_certificates_path: "/etc/ssl/certs/ca-certificates.crt",
  range_chunk_size: 512 * 1024,
  range_max_cached_chunks: 8,
)
```

## Authentication & Credentials

When `credentials_provider` is omitted, `GCSObjectStore` uses `GCSCredentialsProviderChain.default`, which probes providers in the following order:

1. **`GCS_ACCESS_TOKEN`** environment variable -> `StaticGCSCredentialsProvider`
2. **`GOOGLE_APPLICATION_CREDENTIALS`** environment variable (when the file exists) -> `ServiceAccountGCSCredentialsProvider.from_file`
3. **`GCS_EMULATOR_HOST`** or **`STORAGE_EMULATOR_HOST`** environment variable -> `AnonymousGCSCredentialsProvider`
4. **GCE / GKE Metadata Server** (`http://metadata.google.internal`) -> `MetadataServerGCSCredentialsProvider`

On an HTTP `401 Unauthorized` response, `GCSObjectStore` automatically calls `invalidate` on the provider and retries the request once with a fresh token.

### Service Account Key (File or JSON String)

```crystal
require "object-store-gcs"

# Load from a GCP service account JSON key file
creds = ObjectStore::ServiceAccountGCSCredentialsProvider.from_file(
  "/path/to/service-account.json",
  scope: ObjectStore::GCSJwt::DEFAULT_SCOPE,
  refresh_buffer: 5.minutes,
  timeout: 10.seconds,
)

# Or parse from an in-memory JSON string (e.g. from a secret manager)
creds_from_json = ObjectStore::ServiceAccountGCSCredentialsProvider.from_json(
  ENV["GCP_SERVICE_ACCOUNT_JSON"],
)

store = ObjectStore::GCS.new(
  bucket: "my-bucket",
  credentials_provider: creds,
)
```

### GCE / GKE Workload Identity (Metadata Server)

```crystal
creds = ObjectStore::MetadataServerGCSCredentialsProvider.new(
  service_account: "default",
  scopes: "https://www.googleapis.com/auth/devstorage.read_write",
  refresh_buffer: 5.minutes,
  timeout: 2.seconds,
)

store = ObjectStore::GCS.new(bucket: "my-bucket", credentials_provider: creds)
```

### Static Token, Anonymous Access, and Custom Chains

```crystal
# Static Bearer token (with optional expiry)
static_creds = ObjectStore::StaticGCSCredentialsProvider.new(
  access_token: ENV["MY_OAUTH_TOKEN"],
  expires_at: Time.utc + 1.hour,
)

# Anonymous access (public buckets or emulators)
anon_creds = ObjectStore::AnonymousGCSCredentialsProvider.new

# Custom fallback chain
chain = ObjectStore::GCSCredentialsProviderChain.new([
  ObjectStore::ServiceAccountGCSCredentialsProvider.from_file("/etc/gcp/sa.json"),
  ObjectStore::MetadataServerGCSCredentialsProvider.new,
] of ObjectStore::GCSCredentialsProvider)
```

## Emulator Setup (`fake-gcs-server`)

`GCSObjectStore` automatically detects local GCS emulators via environment variables:

- **`GCS_EMULATOR_HOST`** (checked first)
- **`STORAGE_EMULATOR_HOST`** (standard Google Cloud SDK variable, checked second)

If either variable is set (and `endpoint` is not explicitly passed), `GCSObjectStore` points requests at that host—prepending `http://` automatically when no scheme is present—and `GCSCredentialsProviderChain.default` automatically selects `AnonymousGCSCredentialsProvider`.

Start [`fake-gcs-server`](https://github.com/fsouza/fake-gcs-server) locally with Docker:

```bash
docker run -d --rm --name fake-gcs -p 4443:4443 \
  fsouza/fake-gcs-server:latest \
  -scheme http -port 4443 -external-url http://127.0.0.1:4443

# Create a bucket via the GCS JSON API
curl -s -X POST http://127.0.0.1:4443/storage/v1/b \
  -H "Content-Type: application/json" \
  -d '{"name":"local-dev"}'
```

Then point your application at the emulator using either `STORAGE_EMULATOR_HOST` or `GCS_EMULATOR_HOST`:

```bash
export STORAGE_EMULATOR_HOST="http://127.0.0.1:4443"
# or: export GCS_EMULATOR_HOST="127.0.0.1:4443"
```

```crystal
require "object-store-gcs"

# Picks up STORAGE_EMULATOR_HOST / GCS_EMULATOR_HOST and anonymous credentials automatically
store = ObjectStore::GCS.new(bucket: "local-dev")
store.put("events/sample.json", %({"ok":true}).to_slice)
puts String.new(store.get("events/sample.json"))
```

You can also configure the emulator explicitly without environment variables:

```crystal
store = ObjectStore::GCS.new(
  bucket: "local-dev",
  endpoint: "http://127.0.0.1:4443",
  credentials_provider: ObjectStore::AnonymousGCSCredentialsProvider.new,
)
```

## `ObjectStore::Registry` Wiring (`gs://`)

Register an `ObjectStore::GCS` instance with `ObjectStore::Registry` to route `gs://` URIs alongside `file://`, `mem://`, and other backends:

```crystal
require "object-store"
require "object-store-gcs"

registry = ObjectStore::Registry.new
gcs = ObjectStore::GCS.new(bucket: "analytics-lake")
registry.register("gs", gcs)

# Registry#resolve strips the "gs://" scheme and returns {store, relative_path}
store, path = registry.resolve("gs://warehouse/events/2026-01.parquet")
store.put(path, data)
bytes = store.get(path)
```

> **Note:** `ObjectStore::Registry#register("gs", store)` maps the entire `gs://` scheme to a single `ObjectStore` instance and returns everything after `gs://` as `path`. If you want to parse both the bucket and optional prefix directly from a URI into a dedicated store instance, use `ObjectStore::GCS.from_uri("gs://bucket/prefix")`.

## Common Operations

### Conditional Reads & Writes (CAS)

```crystal
# Create only if the object does not exist (ifGenerationMatch=0)
created = store.put_if_absent("locks/job-1.json", %({"owner":"worker-a"}).to_slice)

# Create with metadata response (raises ObjectStore::PreconditionFailedError if it exists)
meta = store.put_opts("state/cursor.json", %({"offset":1}).to_slice, ObjectStore::PutMode::Create)

# Optimistic CAS update using GCS generation (meta.version) or ETag (meta.e_tag)
next_meta = store.put_opts(
  "state/cursor.json",
  %({"offset":2}).to_slice,
  ObjectStore::PutMode.update(meta.version.not_nil!),
)

# Conditional read: raises NotModifiedError on 304, PreconditionFailedError on 412
body = store.get_opts(
  "state/cursor.json",
  ObjectStore::GetOptions.new(if_match: next_meta.e_tag),
)
```

### Streaming Range Reads & Resumable Uploads

```crystal
# Seekable range-backed reader (fetches only requested byte ranges with LRU chunk caching)
store.open_read("data/large.parquet") do |io|
  io.seek(-8, IO::Seek::End)
  footer = Bytes.new(8)
  io.read_fully(footer)
end

# Streaming write (single media upload if < multipart_threshold, resumable upload otherwise)
store.open_write("exports/report.bin") do |io|
  io.write(chunk1)
  io.write(chunk2)
end

# Explicit resumable multipart upload
upload = store.put_multipart("exports/archive.tar")
begin
  upload.put_part(part1)
  upload.put_part(part2)
  upload.complete
rescue ex
  upload.abort
  raise ex
end
```

## Testing & Benchmarking

```bash
crystal spec
crystal spec -Dexecution_context
crystal run --release bench/benchmark.cr
crystal run bench/benchmark.cr -- --json

# Live interoperability validation against fsouza/fake-gcs-server (requires Docker or Apple container CLI)
crystal run -Dexecution_context interop/validate.cr
```
