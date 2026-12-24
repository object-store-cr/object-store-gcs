# Entry point for the `object-store-gcs` shard.
#
# Requiring `"object-store-gcs"` loads the Google Cloud Storage (`GCSObjectStore`
# / `ObjectStore::GCS`) driver, OAuth2 credential providers, RS256 JWT signing
# helpers, connection pool alias, and resumable multipart upload primitives.
#
# ```
# require "object-store-gcs"
#
# store = ObjectStore::GCS.from_uri("gs://my-bucket/prefix")
# store.put("hello.txt", "world".to_slice)
# puts String.new(store.get("hello.txt"))
# store.close
# ```
require "object-store"
require "./object_store/gcs/jwt"
require "./object_store/gcs/credentials"
require "./object_store/gcs/connection_pool"
require "./object_store/gcs/multipart"
require "./object_store/gcs_store"
