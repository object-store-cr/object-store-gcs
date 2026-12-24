require "object-store"

module ObjectStore
  # Keep-alive HTTP connection pool used by `GCSObjectStore`, aliasing
  # `ObjectStore::HttpConnectionPool`.
  #
  # ```
  # pool = ObjectStore::GCSConnectionPool.new(
  #   host: "storage.googleapis.com",
  #   port: 443,
  #   tls: true,
  # )
  # pool.close
  # ```
  alias GCSConnectionPool = HttpConnectionPool
end
