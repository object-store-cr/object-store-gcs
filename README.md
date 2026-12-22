# object-store-gcs

Standalone, pure-Crystal Google Cloud Storage (GCS) `ObjectStore` driver built on [`object-store`](https://github.com/object-store-cr/object-store) with zero external runtime dependencies beyond OpenSSL.

## Features

- **Pluggable GCS Authentication (`GCSCredentialsProvider`):**
  - `ServiceAccountGCSCredentialsProvider`: pure-OpenSSL RSA-SHA256 (RS256) JWT assertion signing and OAuth2 token exchange (`urn:ietf:params:oauth:grant-type:jwt-bearer`) with proactive thread-safe token refresh.
  - `MetadataServerGCSCredentialsProvider`: GCE / GKE Workload Identity metadata server (`Metadata-Flavor: Google`) with automatic refresh.
  - `StaticGCSCredentialsProvider`: static OAuth2 Bearer token with optional expiry.
  - `AnonymousGCSCredentialsProvider`: public buckets and local emulators (`fake-gcs-server`).
  - `GCSCredentialsProviderChain`: automatic credential discovery (`GCS_ACCESS_TOKEN`, `GOOGLE_APPLICATION_CREDENTIALS`, `GCS_EMULATOR_HOST`, GCE metadata server).
- **Full `ObjectStore` Support:**
  - `get`, `get_if_exists`, `get_opts` (`If-Match` -> `PreconditionFailedError`, `If-None-Match` -> `NotModifiedError`), `get_range`, and streaming seekable `RangeReadIO` via `open_read` / `open_read_io`.
  - `head`, `head_size`, `exists?` via GCS JSON metadata (`size`, `etag`, `generation`, `updated`).
  - Atomic conditional writes via `put_if_absent` and `put_opts` (`PutMode::Create` -> `ifGenerationMatch=0`, `PutMode.update(...)` -> `ifGenerationMatch` or `If-Match`).
  - Paginated `list` and `list_with_delimiter` via the GCS JSON Objects API.
  - `delete`, concurrent `delete_many`, native GCS rewrite `copy` / `copy_if_not_exists`, and `rename`.
  - Streaming resumable uploads (`uploadType=resumable` with `Content-Range` chunking and `DELETE` abort on failure) via `put_multipart` and `open_write`.
  - Pooled keep-alive `HTTP::Client` connections with connect/read/write timeouts and exponential backoff + jitter retries on 408/429/5xx and transient network errors.
  - `GCSObjectStore.from_uri("gs://bucket/prefix")` constructor helper.

## Installation

Add this to your application's `shard.yml`:

```yaml
dependencies:
  object-store-gcs:
    github: object-store-cr/object-store-gcs
    branch: main
```

**Native prerequisites:** OpenSSL (`libssl` / `libcrypto`).

## Quick Example

```crystal
require "object-store-gcs"

store = ObjectStore::GCSObjectStore.from_uri("gs://analytics-lake/warehouse")
store.put("demo/hello.txt", "hello from object-store-gcs".to_slice)
puts String.new(store.get("demo/hello.txt"))
```

## Testing & Benchmarking

```bash
crystal spec
crystal spec -Dexecution_context
crystal run --release bench/benchmark.cr
crystal run bench/benchmark.cr -- --json
```
