require "http/client"
require "json"
require "openssl"
require "sync"
require "uri"
require "wait_group"
require "object-store"
require "./gcs/jwt"
require "./gcs/credentials"
require "./gcs/connection_pool"
require "./gcs/multipart"

module ObjectStore
  # Standalone, pure-Crystal Google Cloud Storage (GCS) JSON API `ObjectStore`
  # implementation (also available via the short alias `ObjectStore::GCS`).
  #
  # ### Features
  # - Pluggable OAuth2 authentication (`ServiceAccountGCSCredentialsProvider`,
  #   `MetadataServerGCSCredentialsProvider`, `StaticGCSCredentialsProvider`,
  #   `AnonymousGCSCredentialsProvider`, `GCSCredentialsProviderChain`)
  # - Streaming `RangeReadIO` for `#open_read` / `#open_read_io`
  # - Atomic conditional reads (`#get_opts` 304/412) and writes (`#put_if_absent`,
  #   `#put_opts` with `ifGenerationMatch=0`, `ifGenerationMatch`, or `If-Match`)
  # - Paginated `#list` and `#list_with_delimiter` via the GCS JSON Objects API
  # - Native server-side rewrite `#copy` / `#copy_if_not_exists` and `#rename`
  # - Streaming resumable uploads (`uploadType=resumable`, `Content-Range`,
  #   `DELETE` abort on failure) via `#put_multipart` and `#open_write`
  # - Pooled keep-alive `HTTP::Client` connections with timeouts, automatic
  #   `401` token refresh, and exponential backoff + jitter retries on
  #   408/429/5xx and transient network/TLS errors
  # - Automatic local emulator support via `GCS_EMULATOR_HOST` or
  #   `STORAGE_EMULATOR_HOST`
  #
  # ```
  # require "object-store-gcs"
  #
  # store = ObjectStore::GCS.from_uri("gs://analytics-lake/warehouse")
  # begin
  #   store.put("demo/hello.txt", "hello from object-store-gcs".to_slice)
  #   puts String.new(store.get("demo/hello.txt"))
  # ensure
  #   store.close
  # end
  # ```
  class GCSObjectStore
    include ObjectStore

    # Default Google Cloud Storage JSON API endpoint.
    DEFAULT_ENDPOINT = "https://storage.googleapis.com"

    # Default TCP/TLS connection timeout (`10.seconds`).
    DEFAULT_CONNECT_TIMEOUT = 10.seconds

    # Default HTTP response read timeout (`60.seconds`).
    DEFAULT_READ_TIMEOUT = 60.seconds

    # Default HTTP request write timeout (`60.seconds`).
    DEFAULT_WRITE_TIMEOUT = 60.seconds

    # Default maximum idle keep-alive connections held in `connection_pool`.
    DEFAULT_MAX_POOL_SIZE = 32

    # Default maximum concurrent active HTTP connections.
    DEFAULT_MAX_ACTIVE_CONNECTIONS = 64

    # Default maximum retry attempts for transient HTTP and network failures.
    DEFAULT_MAX_RETRIES = 4

    # Default base exponential backoff delay in milliseconds.
    DEFAULT_BASE_BACKOFF_MS = 100

    # Upper bound on retry backoff delay in milliseconds (`30_000_i64`).
    DEFAULT_MAX_BACKOFF_MS = 30_000_i64

    # Default payload threshold (`16 MiB`) at which uploads switch from
    # single-shot media upload to resumable upload.
    DEFAULT_MULTIPART_THRESHOLD = 16_i64 * 1024 * 1024 # 16 MiB

    # Default resumable upload chunk size (`8 MiB`, a multiple of GCS's 256 KiB quantum).
    DEFAULT_MULTIPART_CHUNK_SIZE = 8_i64 * 1024 * 1024 # 8 MiB

    # Default maximum concurrent fibers used by `#delete_many`.
    DEFAULT_DELETE_CONCURRENCY = 16

    # HTTP status codes retried with exponential backoff + jitter.
    RETRIABLE_STATUS_CODES = {408, 429, 500, 502, 503, 504}

    # Parsed page from a GCS JSON `objects.list` response.
    struct ListPage
      # Object metadata entries returned in this page.
      getter items : Array(ObjectMeta)

      # Common directory prefixes returned when listing with a delimiter.
      getter prefixes : Array(String)

      # Opaque pagination token for fetching the next page, or `nil` on the final page.
      getter next_page_token : String?

      # Creates a new `ListPage`.
      def initialize(
        @items : Array(ObjectMeta),
        @prefixes : Array(String),
        @next_page_token : String?,
      )
      end
    end

    # Target GCS bucket name.
    getter bucket : String

    # Normalized key prefix (without leading or trailing `/`) applied to all object paths.
    getter prefix : String

    # Resolved GCS JSON API base endpoint URL.
    getter endpoint : String

    # Credential provider supplying OAuth2 `Authorization` headers.
    getter credentials_provider : GCSCredentialsProvider

    # Keep-alive HTTP connection pool used for GCS API calls.
    getter connection_pool : GCSConnectionPool

    # Maximum retry attempts on transient errors.
    getter max_retries : Int32

    # Base exponential backoff delay in milliseconds.
    getter base_backoff_ms : Int32

    # Byte threshold at which uploads switch from single media upload to resumable upload.
    getter multipart_threshold : Int64

    # Chunk size in bytes for resumable uploads.
    getter multipart_chunk_size : Int64

    # Returns `true` if TLS/HTTPS is enabled for requests to `#endpoint`.
    getter? use_tls : Bool

    # Chunk size in bytes used by `RangeReadIO` for `#open_read` / `#open_read_io`.
    getter range_chunk_size : Int32

    # Maximum cached chunks per `RangeReadIO` instance.
    getter range_max_cached_chunks : Int32

    @base_uri : URI
    @host_header : String
    @base_path : String
    @prefix_with_slash : String
    @tls_param : Bool | OpenSSL::SSL::Context::Client
    @connect_timeout : Time::Span
    @read_timeout : Time::Span
    @write_timeout : Time::Span

    # Parses a `gs://bucket[/prefix]` URI and returns a configured `GCSObjectStore`.
    #
    # Extracts the bucket name from the URI host and the optional prefix from the
    # URL-decoded URI path, forwarding all remaining options to `#initialize`.
    # Raises `ArgumentError` if the URI scheme is not `"gs"` or the bucket name
    # is empty.
    #
    # ```
    # store = ObjectStore::GCSObjectStore.from_uri(
    #   "gs://analytics-lake/warehouse/events",
    #   credentials_provider: ObjectStore::ServiceAccountGCSCredentialsProvider.from_file("/etc/gcp/sa.json"),
    # )
    # ```
    def self.from_uri(
      uri : String,
      credentials_provider : GCSCredentialsProvider? = nil,
      endpoint : String? = nil,
      connect_timeout : Time::Span = DEFAULT_CONNECT_TIMEOUT,
      read_timeout : Time::Span = DEFAULT_READ_TIMEOUT,
      write_timeout : Time::Span = DEFAULT_WRITE_TIMEOUT,
      max_pool_size : Int32 = DEFAULT_MAX_POOL_SIZE,
      max_active_connections : Int32 = DEFAULT_MAX_ACTIVE_CONNECTIONS,
      max_retries : Int32 = DEFAULT_MAX_RETRIES,
      base_backoff_ms : Int32 = DEFAULT_BASE_BACKOFF_MS,
      multipart_threshold : Int64 = DEFAULT_MULTIPART_THRESHOLD,
      multipart_chunk_size : Int64 = DEFAULT_MULTIPART_CHUNK_SIZE,
      use_tls : Bool? = nil,
      tls_context : OpenSSL::SSL::Context::Client? = nil,
      ca_certificates_path : String? = nil,
      range_chunk_size : Int32 = RangeReadIO::DEFAULT_CHUNK_SIZE,
      range_max_cached_chunks : Int32 = RangeReadIO::DEFAULT_MAX_CACHED_CHUNKS,
    ) : self
      parsed = URI.parse(uri)
      unless parsed.scheme == "gs"
        raise ArgumentError.new("GCSObjectStore.from_uri expects a 'gs://' URI, got #{uri.inspect}")
      end
      bucket = parsed.host
      if bucket.nil? || bucket.empty?
        raise ArgumentError.new("GCSObjectStore.from_uri requires a bucket name in #{uri.inspect}")
      end
      prefix = URI.decode(parsed.path).strip('/')
      new(
        bucket: bucket,
        prefix: prefix,
        endpoint: endpoint,
        credentials_provider: credentials_provider,
        connect_timeout: connect_timeout,
        read_timeout: read_timeout,
        write_timeout: write_timeout,
        max_pool_size: max_pool_size,
        max_active_connections: max_active_connections,
        max_retries: max_retries,
        base_backoff_ms: base_backoff_ms,
        multipart_threshold: multipart_threshold,
        multipart_chunk_size: multipart_chunk_size,
        use_tls: use_tls,
        tls_context: tls_context,
        ca_certificates_path: ca_certificates_path,
        range_chunk_size: range_chunk_size,
        range_max_cached_chunks: range_max_cached_chunks,
      )
    end

    # Percent-encodes a GCS object name as a single URI path segment (encoding
    # `/` as `%2F` as required by the GCS JSON API).
    #
    # ```
    # ObjectStore::GCSObjectStore.encode_object_name("a/b/file.txt") # => "a%2Fb%2Ffile.txt"
    # ```
    def self.encode_object_name(name : String) : String
      URI.encode_path_segment(name)
    end

    # Parses a GCS JSON object metadata document into `ObjectMeta`.
    #
    # Maps `name` (with optional `strip_prefix` removed) to `ObjectMeta#path`,
    # `size` to `ObjectMeta#size`, `etag` to `ObjectMeta#e_tag`, `generation`
    # to `ObjectMeta#version`, and `updated` (falling back to `timeCreated`) to
    # `ObjectMeta#last_modified`.
    #
    # ```
    # meta = ObjectStore::GCSObjectStore.parse_object_meta(
    #   %({"name":"warehouse/a.bin","size":"42","etag":"abc","generation":"1"}),
    #   strip_prefix: "warehouse/",
    # )
    # meta.path # => "a.bin"
    # meta.size # => 42_i64
    # ```
    def self.parse_object_meta(json_body : String, fallback_path : String = "", strip_prefix : String = "") : ObjectMeta
      scanner = ListJsonScanner.new(json_body)
      scanner.parse_single_object(fallback_path: fallback_path, strip_prefix: strip_prefix)
    end

    # Parses a GCS JSON `objects.list` response page into `ListPage`.
    #
    # Extracts `items`, `prefixes`, and `nextPageToken`, removing `strip_prefix`
    # from object paths and common prefixes when present.
    #
    # ```
    # page = ObjectStore::GCSObjectStore.parse_list_json(
    #   %({"items":[{"name":"dir/a.txt","size":"5"}],"prefixes":["dir/sub/"]}),
    #   strip_prefix: "dir/",
    # )
    # page.items.map(&.path) # => ["a.txt"]
    # page.prefixes          # => ["sub/"]
    # ```
    def self.parse_list_json(json_body : String, strip_prefix : String = "") : ListPage
      scanner = ListJsonScanner.new(json_body)
      scanner.parse_list_page(strip_prefix: strip_prefix)
    end

    # :nodoc:
    # Fast, RFC 8259-compliant streaming UTF-8 JSON scanner for GCS metadata
    # and `objects.list` payloads. Uses SWAR 8-byte string scanning, single-pass
    # ASCII String construction, unaligned integer key matching, direct decimal
    # size parsing, and cached RFC 3339 UTC timestamp decoding.
    private struct ListJsonScanner
      KEY_NAME = 0x003a22656d616e22_u64 # "\"name\":" (7 bytes LE)
      KEY_SIZE = 0x003a22657a697322_u64 # "\"size\":" (7 bytes LE)
      KEY_ETAG = 0x003a226761746522_u64 # "\"etag\":" (7 bytes LE)
      KEY_UPD8 = 0x6465746164707522_u64 # "\"updated" (8 bytes LE)
      KEY_GEN8 = 0x746172656e656722_u64 # "\"generat" (8 bytes LE)
      KEY_GEN5 = 0x3a226e6f69746172_u64 # "ration\":" (8 bytes LE at +5)
      KEY_TC8  = 0x657243656d697422_u64 # "\"timeCre" (8 bytes LE)
      KEY_TC6  = 0x3a22646574616572_u64 # "reated\":" (8 bytes LE at +6)
      MASK7    = 0x00FFFFFFFFFFFFFF_u64

      @ptr : UInt8*
      @len : Int32
      @pos : Int32
      @last_ts_start : Int32
      @last_ts_len : Int32
      @last_ts_val : Time?

      def initialize(json : String)
        @ptr = json.to_unsafe
        @len = json.bytesize
        @pos = 0
        @last_ts_start = -1
        @last_ts_len = 0
        @last_ts_val = nil
      end

      @[AlwaysInline]
      private def read_u16_le(p : UInt8*) : UInt16
        val = 0_u16
        Intrinsics.memcpy(pointerof(val).as(Void*), p.as(Void*), 2_u64, false)
        val
      end

      @[AlwaysInline]
      private def read_u32_le(p : UInt8*) : UInt32
        val = 0_u32
        Intrinsics.memcpy(pointerof(val).as(Void*), p.as(Void*), 4_u64, false)
        val
      end

      @[AlwaysInline]
      private def read_u64_le(p : UInt8*) : UInt64
        val = 0_u64
        Intrinsics.memcpy(pointerof(val).as(Void*), p.as(Void*), 8_u64, false)
        val
      end

      @[NoInline]
      private def parse_error(msg : String, at_pos : Int32 = @pos) : NoReturn
        raise JSON::ParseException.new(msg, 1, at_pos + 1)
      end

      def parse_list_page(strip_prefix : String) : ListPage
        estimated_items = @len >= 512 ? Math.min(@len // 180, 8192) : 8
        items = Array(ObjectMeta).new(estimated_items)
        prefixes = [] of String
        next_page_token : String? = nil

        skip_ws
        expect_byte('{'.ord.to_u8)
        skip_ws
        if @pos < @len && @ptr[@pos] == '}'.ord.to_u8
          @pos += 1
          return ListPage.new(items: items, prefixes: prefixes, next_page_token: next_page_token)
        end

        loop do
          skip_ws
          kstart, klen, kesc, _ = scan_string_bounds
          skip_ws
          expect_byte(':'.ord.to_u8)
          skip_ws

          if !kesc
            if klen == 5 && match_bytes?(kstart, "items")
              read_items_array(items, strip_prefix)
            elsif klen == 8 && match_bytes?(kstart, "prefixes")
              read_prefixes_array(prefixes, strip_prefix)
            elsif klen == 13 && match_bytes?(kstart, "nextPageToken")
              if val = read_string_or_null
                next_page_token = val unless val.empty?
              end
            else
              skip_value
            end
          else
            case unescape_json_string(kstart, klen)
            when "items"
              read_items_array(items, strip_prefix)
            when "prefixes"
              read_prefixes_array(prefixes, strip_prefix)
            when "nextPageToken"
              if val = read_string_or_null
                next_page_token = val unless val.empty?
              end
            else
              skip_value
            end
          end

          skip_ws
          break unless consume_comma_or_end('}'.ord.to_u8)
        end

        ListPage.new(items: items, prefixes: prefixes, next_page_token: next_page_token)
      end

      def parse_single_object(fallback_path : String, strip_prefix : String) : ObjectMeta
        skip_ws
        read_object_meta(fallback_path: fallback_path, strip_prefix: strip_prefix)
      end

      private def read_prefixes_array(prefixes : Array(String), strip_prefix : String) : Nil
        if @pos < @len && @ptr[@pos] == 'n'.ord.to_u8
          expect_null
          return
        end
        expect_byte('['.ord.to_u8)
        skip_ws
        if @pos < @len && @ptr[@pos] == ']'.ord.to_u8
          @pos += 1
          return
        end
        loop do
          skip_ws
          sstart, slen, sesc, sascii = scan_string_bounds
          prefixes << decode_string(sstart, slen, sesc, sascii, strip_prefix)
          skip_ws
          break unless consume_comma_or_end(']'.ord.to_u8)
        end
      end

      private def read_items_array(items : Array(ObjectMeta), strip_prefix : String) : Nil
        if @pos < @len && @ptr[@pos] == 'n'.ord.to_u8
          expect_null
          return
        end
        expect_byte('['.ord.to_u8)
        skip_ws
        if @pos < @len && @ptr[@pos] == ']'.ord.to_u8
          @pos += 1
          return
        end

        ptr = @ptr
        len = @len
        strip_len = strip_prefix.bytesize

        loop do
          skip_ws
          items << read_object_meta_fast(fallback_path: "", strip_prefix: strip_prefix, strip_len: strip_len)
          pos = @pos
          if pos < len
            b = ptr[pos]
            if b == ','.ord.to_u8
              @pos = pos &+ 1
              next
            elsif b == ']'.ord.to_u8
              @pos = pos &+ 1
              break
            end
          end
          skip_ws
          break unless consume_comma_or_end(']'.ord.to_u8)
        end
      end

      @[AlwaysInline]
      private def read_object_meta(fallback_path : String, strip_prefix : String) : ObjectMeta
        read_object_meta_fast(fallback_path: fallback_path, strip_prefix: strip_prefix, strip_len: strip_prefix.bytesize)
      end

      @[AlwaysInline]
      private def read_object_meta_fast(fallback_path : String, strip_prefix : String, strip_len : Int32) : ObjectMeta
        ptr = @ptr
        len = @len
        pos = @pos
        if pos >= len || ptr[pos] != '{'.ord.to_u8
          parse_error("Unexpected token in GCS JSON", pos)
        end
        pos &+= 1

        name : String? = nil
        size = 0_i64
        etag : String? = nil
        generation : String? = nil
        updated : Time? = nil
        time_created : Time? = nil

        if pos < len && ptr[pos] <= 0x20_u8
          pos = skip_ws_from(pos)
        end
        if pos < len && ptr[pos] == '}'.ord.to_u8
          @pos = pos &+ 1
          return ObjectMeta.new(
            path: fallback_path.empty? ? "" : GCSObjectStore.strip_store_prefix(fallback_path, strip_prefix),
            size: size,
            last_modified: nil,
            e_tag: nil,
            version: nil,
          )
        end

        loop do
          if pos < len && ptr[pos] <= 0x20_u8
            pos = skip_ws_from(pos)
          end

          handled = false
          {% unless flag?(:big_endian) %}
            if pos &+ 16 <= len && ptr[pos] == '"'.ord.to_u8
              case ptr[pos &+ 1]
              when 'n'.ord.to_u8
                if (read_u64_le(ptr + pos) & MASK7) == KEY_NAME
                  vpos = pos &+ 7
                  if ptr[vpos] == '"'.ord.to_u8
                    sstart = vpos &+ 1
                    epos, esc, ascii = swar_scan_str(ptr, sstart, len)
                    if !esc && epos >= 0
                      name = make_stripped_string(sstart, epos &- sstart, ascii, strip_prefix, strip_len)
                      pos = epos &+ 1
                      handled = true
                    end
                  end
                end
              when 's'.ord.to_u8
                if (read_u64_le(ptr + pos) & MASK7) == KEY_SIZE
                  vpos = pos &+ 7
                  if ptr[vpos] == '"'.ord.to_u8
                    dpos = vpos &+ 1
                    d0 = ptr[dpos] &- '0'.ord.to_u8
                    if d0 <= 9_u8
                      val = d0.to_u64
                      dpos &+= 1
                      while dpos < len
                        ch = ptr[dpos]
                        if ch == '"'.ord.to_u8
                          size = val.to_i64!
                          pos = dpos &+ 1
                          handled = true
                          break
                        end
                        d = ch &- '0'.ord.to_u8
                        break if d > 9_u8
                        val = val &* 10_u64 &+ d.to_u64
                        dpos &+= 1
                      end
                    end
                  end
                end
              when 'e'.ord.to_u8
                if (read_u64_le(ptr + pos) & MASK7) == KEY_ETAG
                  vpos = pos &+ 7
                  if ptr[vpos] == '"'.ord.to_u8
                    sstart = vpos &+ 1
                    epos, esc, ascii = swar_scan_str(ptr, sstart, len)
                    if !esc && epos >= 0
                      etag = make_string(sstart, epos &- sstart, ascii)
                      pos = epos &+ 1
                      handled = true
                    end
                  end
                end
              when 'g'.ord.to_u8
                if read_u64_le(ptr + pos) == KEY_GEN8 && read_u64_le(ptr + pos + 5) == KEY_GEN5
                  vpos = pos &+ 13
                  if ptr[vpos] == '"'.ord.to_u8
                    sstart = vpos &+ 1
                    epos, esc, ascii = swar_scan_str(ptr, sstart, len)
                    if !esc && epos >= 0
                      generation = make_string(sstart, epos &- sstart, ascii)
                      pos = epos &+ 1
                      handled = true
                    end
                  end
                end
              when 'u'.ord.to_u8
                if read_u64_le(ptr + pos) == KEY_UPD8 && read_u16_le(ptr + pos + 8) == 0x3a22_u16
                  vpos = pos &+ 10
                  if ptr[vpos] == '"'.ord.to_u8
                    sstart = vpos &+ 1
                    epos, esc, _ = swar_scan_str(ptr, sstart, len)
                    if !esc && epos >= 0
                      updated = parse_cached_rfc3339(sstart, epos &- sstart)
                      pos = epos &+ 1
                      handled = true
                    end
                  end
                end
              when 't'.ord.to_u8
                if read_u64_le(ptr + pos) == KEY_TC8 && read_u64_le(ptr + pos + 6) == KEY_TC6
                  vpos = pos &+ 14
                  if ptr[vpos] == '"'.ord.to_u8
                    sstart = vpos &+ 1
                    epos, esc, _ = swar_scan_str(ptr, sstart, len)
                    if !esc && epos >= 0
                      time_created = parse_cached_rfc3339(sstart, epos &- sstart) if updated.nil?
                      pos = epos &+ 1
                      handled = true
                    end
                  end
                end
              else
                # Unknown compact field (e.g. "kind", "contentType", "md5Hash", etc.)
                if ptr[pos &+ 1] != '\\'.ord.to_u8
                  knext = swar_skip_str(ptr, pos &+ 1, len)
                  if knext > 0 && knext < len && ptr[knext] == ':'.ord.to_u8
                    vpos = knext &+ 1
                    if vpos < len && ptr[vpos] == '"'.ord.to_u8
                      vnext = swar_skip_str(ptr, vpos &+ 1, len)
                      if vnext > 0
                        pos = vnext
                        handled = true
                      end
                    end
                  end
                end
              end
            end
          {% end %}

          unless handled
            @pos = pos
            kstart, klen, kesc, _ = scan_string_bounds
            skip_ws
            expect_byte(':'.ord.to_u8)
            skip_ws

            if !kesc
              case klen
              when 4
                if match_bytes?(kstart, "name")
                  name = read_string_or_null(strip_prefix)
                elsif match_bytes?(kstart, "size")
                  size = read_int64_value
                elsif match_bytes?(kstart, "etag")
                  etag = read_string_or_null
                else
                  skip_value
                end
              when 7
                if match_bytes?(kstart, "updated")
                  updated = read_rfc3339_value
                else
                  skip_value
                end
              when 10
                if match_bytes?(kstart, "generation")
                  generation = read_string_or_int
                else
                  skip_value
                end
              when 11
                if match_bytes?(kstart, "timeCreated")
                  tc = read_rfc3339_value
                  time_created = tc if updated.nil?
                else
                  skip_value
                end
              else
                skip_value
              end
            else
              case unescape_json_string(kstart, klen)
              when "name"
                name = read_string_or_null(strip_prefix)
              when "size"
                size = read_int64_value
              when "etag"
                etag = read_string_or_null
              when "generation"
                generation = read_string_or_int
              when "updated"
                updated = read_rfc3339_value
              when "timeCreated"
                tc = read_rfc3339_value
                time_created = tc if updated.nil?
              else
                skip_value
              end
            end
            pos = @pos
          end

          if pos < len
            b = ptr[pos]
            if b == ','.ord.to_u8
              pos &+= 1
              next
            elsif b == '}'.ord.to_u8
              pos &+= 1
              break
            elsif b <= 0x20_u8
              pos = skip_ws_from(pos)
              if pos < len
                b2 = ptr[pos]
                if b2 == ','.ord.to_u8
                  pos &+= 1
                  next
                elsif b2 == '}'.ord.to_u8
                  pos &+= 1
                  break
                end
              end
            end
          end
          parse_error("Expected ',' or '}' in GCS JSON", pos)
        end

        @pos = pos
        resolved_path = name || (fallback_path.empty? ? "" : GCSObjectStore.strip_store_prefix(fallback_path, strip_prefix))
        ObjectMeta.new(
          path: resolved_path,
          size: size,
          last_modified: updated || time_created,
          e_tag: etag,
          version: generation,
        )
      end

      @[AlwaysInline]
      private def parse_cached_rfc3339(sstart : Int32, slen : Int32) : Time?
        if slen == @last_ts_len && slen > 0 && bytes_equal?(@ptr + sstart, @ptr + @last_ts_start, slen)
          return @last_ts_val
        end
        t = GCSObjectStore.parse_rfc3339_bytes(@ptr + sstart, slen)
        @last_ts_start = sstart
        @last_ts_len = slen
        @last_ts_val = t
        t
      end

      @[AlwaysInline]
      private def bytes_equal?(a : UInt8*, b : UInt8*, len : Int32) : Bool
        {% if flag?(:big_endian) %}
          LibC.memcmp(a, b, len) == 0
        {% else %}
          i = 0
          while i &+ 8 <= len
            return false if read_u64_le(a + i) != read_u64_le(b + i)
            i &+= 8
          end
          while i < len
            return false if a[i] != b[i]
            i &+= 1
          end
          true
        {% end %}
      end

      @[AlwaysInline]
      private def skip_ws : Nil
        if @pos < @len && @ptr[@pos] <= 0x20_u8
          @pos = skip_ws_from(@pos)
        end
      end

      @[NoInline]
      private def skip_ws_from(pos : Int32) : Int32
        ptr = @ptr
        len = @len
        while pos < len
          b = ptr[pos]
          break if b > 0x20_u8 || (b != 0x20_u8 && b != 0x0a_u8 && b != 0x0d_u8 && b != 0x09_u8)
          pos &+= 1
        end
        pos
      end

      @[AlwaysInline]
      private def expect_byte(expected : UInt8) : Nil
        if @pos >= @len || @ptr[@pos] != expected
          parse_error("Unexpected token in GCS JSON")
        end
        @pos &+= 1
      end

      @[AlwaysInline]
      private def consume_comma_or_end(closing : UInt8) : Bool
        parse_error("Unexpected EOF in GCS JSON") if @pos >= @len
        b = @ptr[@pos]
        if b == ','.ord.to_u8
          @pos &+= 1
          true
        elsif b == closing
          @pos &+= 1
          false
        else
          parse_error("Expected ',' or '#{closing.chr}' in GCS JSON")
        end
      end

      @[AlwaysInline]
      private def expect_null : Nil
        if @pos + 4 > @len ||
           @ptr[@pos] != 'n'.ord.to_u8 ||
           @ptr[@pos + 1] != 'u'.ord.to_u8 ||
           @ptr[@pos + 2] != 'l'.ord.to_u8 ||
           @ptr[@pos + 3] != 'l'.ord.to_u8
          parse_error("Expected null in GCS JSON")
        end
        @pos &+= 4
      end

      @[AlwaysInline]
      private def match_bytes?(start : Int32, literal : String) : Bool
        LibC.memcmp(@ptr + start, literal.to_unsafe, literal.bytesize) == 0
      end

      # SWAR 8-byte scan until closing `"` or `\`, tracking high-bit for pure-ASCII detection.
      # Returns `{hit_pos, has_escape, is_ascii}` (or `{-1, false, false}` on EOF).
      @[AlwaysInline]
      private def swar_scan_str(ptr : UInt8*, start : Int32, len : Int32) : {Int32, Bool, Bool}
        pos = start
        non_ascii = 0_u64
        {% unless flag?(:big_endian) %}
          while pos &+ 8 <= len
            w = read_u64_le(ptr + pos)
            q = w ^ 0x2222222222222222_u64
            bs = w ^ 0x5C5C5C5C5C5C5C5C_u64
            hit = (((q &- 0x0101010101010101_u64) & ~q) | ((bs &- 0x0101010101010101_u64) & ~bs)) & 0x8080808080808080_u64
            if hit != 0_u64
              tz = (hit.trailing_zeros_count >> 3).to_i32
              hit_pos = pos &+ tz
              if ptr[hit_pos] == '"'.ord.to_u8
                if tz > 0
                  mask = (1_u64.unsafe_shl(tz * 8) &- 1_u64) & 0x8080808080808080_u64
                  non_ascii |= (w & mask)
                end
                return {hit_pos, false, non_ascii == 0_u64}
              else
                return {hit_pos, true, false}
              end
            end
            non_ascii |= (w & 0x8080808080808080_u64)
            pos &+= 8
          end
        {% end %}
        while pos < len
          b = ptr[pos]
          if b == '"'.ord.to_u8
            return {pos, false, non_ascii == 0_u64}
          elsif b == '\\'.ord.to_u8
            return {pos, true, false}
          end
          non_ascii |= (b & 0x80_u8).to_u64
          pos &+= 1
        end
        {-1, false, false}
      end

      # SWAR 8-byte string skipper (handles escapes). Returns position AFTER closing `"` or -1 on EOF.
      @[AlwaysInline]
      private def swar_skip_str(ptr : UInt8*, start : Int32, len : Int32) : Int32
        pos = start
        {% unless flag?(:big_endian) %}
          while pos &+ 8 <= len
            w = read_u64_le(ptr + pos)
            q = w ^ 0x2222222222222222_u64
            bs = w ^ 0x5C5C5C5C5C5C5C5C_u64
            hit = (((q &- 0x0101010101010101_u64) & ~q) | ((bs &- 0x0101010101010101_u64) & ~bs)) & 0x8080808080808080_u64
            if hit != 0_u64
              tz = (hit.trailing_zeros_count >> 3).to_i32
              hit_pos = pos &+ tz
              if ptr[hit_pos] == '"'.ord.to_u8
                return hit_pos &+ 1
              else
                pos = hit_pos &+ 2
                next
              end
            end
            pos &+= 8
          end
        {% end %}
        while pos < len
          b = ptr[pos]
          if b == '"'.ord.to_u8
            return pos &+ 1
          elsif b == '\\'.ord.to_u8
            pos &+= 2
            next
          end
          pos &+= 1
        end
        -1
      end

      @[AlwaysInline]
      private def scan_string_bounds : {Int32, Int32, Bool, Bool}
        ptr = @ptr
        pos = @pos
        len = @len
        parse_error("Expected string in GCS JSON", pos) if pos >= len || ptr[pos] != '"'.ord.to_u8
        start = pos &+ 1
        epos, esc, ascii = swar_scan_str(ptr, start, len)
        if !esc && epos >= 0
          @pos = epos &+ 1
          return {start, epos &- start, false, ascii}
        elsif esc
          return scan_escaped_string_bounds(start, epos)
        end
        parse_error("Unterminated string in GCS JSON", len)
      end

      @[NoInline]
      private def scan_escaped_string_bounds(start : Int32, pos : Int32) : {Int32, Int32, Bool, Bool}
        ptr = @ptr
        len = @len
        while pos < len
          b = ptr[pos]
          if b == '"'.ord.to_u8
            @pos = pos &+ 1
            return {start, pos &- start, true, false}
          elsif b == '\\'.ord.to_u8
            pos &+= 2
            next
          end
          pos &+= 1
        end
        parse_error("Unterminated escaped string in GCS JSON", pos)
      end

      @[AlwaysInline]
      private def skip_string : Nil
        next_pos = swar_skip_str(@ptr, @pos &+ 1, @len)
        parse_error("Unterminated string in GCS JSON", @len) if next_pos < 0
        @pos = next_pos
      end

      private def skip_value : Nil
        skip_ws
        parse_error("Unexpected EOF in GCS JSON") if @pos >= @len
        b = @ptr[@pos]
        if b == '"'.ord.to_u8
          skip_string
        elsif b == '{'.ord.to_u8
          skip_container('{'.ord.to_u8, '}'.ord.to_u8)
        elsif b == '['.ord.to_u8
          skip_container('['.ord.to_u8, ']'.ord.to_u8)
        elsif b == 't'.ord.to_u8
          parse_error("Invalid literal") unless @pos + 4 <= @len && match_bytes?(@pos, "true")
          @pos += 4
        elsif b == 'f'.ord.to_u8
          parse_error("Invalid literal") unless @pos + 5 <= @len && match_bytes?(@pos, "false")
          @pos += 5
        elsif b == 'n'.ord.to_u8
          expect_null
        elsif b == '-'.ord.to_u8 || (b >= '0'.ord.to_u8 && b <= '9'.ord.to_u8)
          skip_number
        else
          parse_error("Unexpected token in GCS JSON")
        end
      end

      private def skip_container(open_b : UInt8, close_b : UInt8) : Nil
        ptr = @ptr
        len = @len
        @pos += 1
        depth = 1
        while @pos < len && depth > 0
          b = ptr[@pos]
          if b == '"'.ord.to_u8
            skip_string
            next
          elsif b == open_b
            depth += 1
          elsif b == close_b
            depth -= 1
          end
          @pos += 1
        end
        parse_error("Unterminated container in GCS JSON") if depth != 0
      end

      private def skip_number : Nil
        ptr = @ptr
        pos = @pos
        len = @len
        pos += 1 if pos < len && ptr[pos] == '-'.ord.to_u8
        while pos < len
          b = ptr[pos]
          if (b >= '0'.ord.to_u8 && b <= '9'.ord.to_u8) ||
             b == '.'.ord.to_u8 || b == 'e'.ord.to_u8 || b == 'E'.ord.to_u8 ||
             b == '+'.ord.to_u8 || b == '-'.ord.to_u8
            pos += 1
          else
            break
          end
        end
        @pos = pos
      end

      @[AlwaysInline]
      private def make_string(start : Int32, slen : Int32, is_ascii : Bool) : String
        return "" if slen == 0
        if is_ascii
          String.new(slen) do |buf|
            Intrinsics.memcpy(buf.as(Void*), (@ptr + start).as(Void*), slen.to_u64, false)
            {slen, slen}
          end
        else
          String.new(Slice.new(@ptr + start, slen))
        end
      end

      @[AlwaysInline]
      private def make_stripped_string(start : Int32, slen : Int32, is_ascii : Bool, strip_prefix : String, strip_len : Int32) : String
        if strip_len > 0 && slen >= strip_len && LibC.memcmp(@ptr + start, strip_prefix.to_unsafe, strip_len) == 0
          start &+= strip_len
          slen &-= strip_len
        end
        make_string(start, slen, is_ascii)
      end

      @[AlwaysInline]
      private def read_string_or_null(strip_prefix : String = "") : String?
        parse_error("Unexpected EOF in GCS JSON") if @pos >= @len
        b = @ptr[@pos]
        if b == '"'.ord.to_u8
          sstart, slen, sesc, sascii = scan_string_bounds
          decode_string(sstart, slen, sesc, sascii, strip_prefix)
        elsif b == 'n'.ord.to_u8
          expect_null
          nil
        else
          parse_error("Expected string or null in GCS JSON")
        end
      end

      @[AlwaysInline]
      private def read_int64_value : Int64
        parse_error("Unexpected EOF in GCS JSON") if @pos >= @len
        b = @ptr[@pos]
        if b == '"'.ord.to_u8
          sstart, slen, sesc, _ = scan_string_bounds
          if !sesc
            parse_ascii_i64(@ptr + sstart, slen) || 0_i64
          else
            unescape_json_string(sstart, slen).to_i64? || 0_i64
          end
        elsif b == '-'.ord.to_u8 || (b >= '0'.ord.to_u8 && b <= '9'.ord.to_u8)
          start = @pos
          skip_number
          parse_ascii_i64(@ptr + start, @pos - start) || 0_i64
        elsif b == 'n'.ord.to_u8
          expect_null
          0_i64
        else
          skip_value
          0_i64
        end
      end

      @[AlwaysInline]
      private def read_string_or_int : String?
        parse_error("Unexpected EOF in GCS JSON") if @pos >= @len
        b = @ptr[@pos]
        if b == '"'.ord.to_u8
          sstart, slen, sesc, sascii = scan_string_bounds
          decode_string(sstart, slen, sesc, sascii)
        elsif b == '-'.ord.to_u8 || (b >= '0'.ord.to_u8 && b <= '9'.ord.to_u8)
          start = @pos
          skip_number
          make_string(start, @pos - start, true)
        elsif b == 'n'.ord.to_u8
          expect_null
          nil
        else
          skip_value
          nil
        end
      end

      @[AlwaysInline]
      private def read_rfc3339_value : Time?
        parse_error("Unexpected EOF in GCS JSON") if @pos >= @len
        b = @ptr[@pos]
        if b == '"'.ord.to_u8
          sstart, slen, sesc, _ = scan_string_bounds
          if !sesc
            parse_cached_rfc3339(sstart, slen)
          else
            GCSObjectStore.parse_rfc3339_quietly(unescape_json_string(sstart, slen))
          end
        elsif b == 'n'.ord.to_u8
          expect_null
          nil
        else
          skip_value
          nil
        end
      end

      @[AlwaysInline]
      private def decode_string(start : Int32, slen : Int32, has_escape : Bool, is_ascii : Bool, strip_prefix : String = "") : String
        unless has_escape
          return make_stripped_string(start, slen, is_ascii, strip_prefix, strip_prefix.bytesize)
        end

        unescaped = unescape_json_string(start, slen)
        strip_prefix.empty? ? unescaped : GCSObjectStore.strip_store_prefix(unescaped, strip_prefix)
      end

      @[NoInline]
      private def unescape_json_string(start : Int32, slen : Int32) : String
        ptr = @ptr
        i = start
        end_pos = start + slen
        String.build(slen) do |io|
          while i < end_pos
            b = ptr[i]
            if b == '\\'.ord.to_u8
              i += 1
              parse_error("Invalid escape in GCS JSON", i) if i >= end_pos
              esc = ptr[i]
              case esc
              when '"'.ord.to_u8  then io.write_byte('"'.ord.to_u8)
              when '\\'.ord.to_u8 then io.write_byte('\\'.ord.to_u8)
              when '/'.ord.to_u8  then io.write_byte('/'.ord.to_u8)
              when 'b'.ord.to_u8  then io.write_byte(0x08_u8)
              when 'f'.ord.to_u8  then io.write_byte(0x0c_u8)
              when 'n'.ord.to_u8  then io.write_byte('\n'.ord.to_u8)
              when 'r'.ord.to_u8  then io.write_byte('\r'.ord.to_u8)
              when 't'.ord.to_u8  then io.write_byte('\t'.ord.to_u8)
              when 'u'.ord.to_u8
                parse_error("Invalid unicode escape", i) if i + 4 >= end_pos
                cp = parse_hex4(ptr + i + 1)
                i += 4
                if cp >= 0xD800 && cp <= 0xDBFF
                  if i + 6 < end_pos && ptr[i + 1] == '\\'.ord.to_u8 && ptr[i + 2] == 'u'.ord.to_u8
                    low = parse_hex4(ptr + i + 3)
                    if low >= 0xDC00 && low <= 0xDFFF
                      cp = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00)
                      i += 6
                    else
                      parse_error("Invalid UTF-16 surrogate pair in GCS JSON", i)
                    end
                  else
                    parse_error("Unpaired high UTF-16 surrogate in GCS JSON", i)
                  end
                elsif cp >= 0xDC00 && cp <= 0xDFFF
                  parse_error("Unpaired low UTF-16 surrogate in GCS JSON", i)
                end
                io << cp.unsafe_chr
              else
                parse_error("Unknown escape sequence", i)
              end
              i += 1
            else
              seg_start = i
              while i < end_pos && ptr[i] != '\\'.ord.to_u8
                i += 1
              end
              io.write(Slice.new(ptr + seg_start, i - seg_start))
            end
          end
        end
      end

      private def parse_hex4(p : UInt8*) : Int32
        val = 0
        4.times do |j|
          b = p[j]
          d = if b >= '0'.ord.to_u8 && b <= '9'.ord.to_u8
                (b - '0'.ord.to_u8).to_i32
              elsif b >= 'a'.ord.to_u8 && b <= 'f'.ord.to_u8
                (b - 'a'.ord.to_u8).to_i32 + 10
              elsif b >= 'A'.ord.to_u8 && b <= 'F'.ord.to_u8
                (b - 'A'.ord.to_u8).to_i32 + 10
              else
                parse_error("Invalid hex digit in unicode escape")
              end
          val = (val << 4) | d
        end
        val
      end

      @[AlwaysInline]
      private def parse_ascii_i64(p : UInt8*, n : Int32) : Int64?
        return nil if n <= 0
        i = 0
        neg = false
        if p[0] == '-'.ord.to_u8
          neg = true
          i = 1
          return nil if n == 1
        end
        val = 0_u64
        while i < n
          d = p[i] &- '0'.ord.to_u8
          return nil if d > 9_u8
          val = val &* 10_u64 &+ d.to_u64
          i += 1
        end
        neg ? -val.to_i64! : val.to_i64!
      end
    end

    # :nodoc:
    protected def self.strip_store_prefix(key : String, prefix_with_slash : String) : String
      if !prefix_with_slash.empty? && key.starts_with?(prefix_with_slash)
        key[prefix_with_slash.size..]
      else
        key
      end
    end

    # :nodoc:
    protected def self.parse_rfc3339_quietly(str : String) : Time?
      return nil if str.empty?
      parse_rfc3339_bytes(str.to_unsafe, str.bytesize)
    end

    # :nodoc:
    # Fast inline RFC 3339 UTC byte parser (`YYYY-MM-DDTHH:MM:SS[.fff...]Z`).
    # Falls back to `Time.parse_rfc3339` for non-UTC offsets or exotic inputs.
    protected def self.parse_rfc3339_bytes(ptr : UInt8*, len : Int32) : Time?
      return nil if len == 0
      if len >= 20 &&
         ptr[4] == '-'.ord.to_u8 && ptr[7] == '-'.ord.to_u8 &&
         (ptr[10] == 'T'.ord.to_u8 || ptr[10] == 't'.ord.to_u8 || ptr[10] == ' '.ord.to_u8) &&
         ptr[13] == ':'.ord.to_u8 && ptr[16] == ':'.ord.to_u8
        y0 = ptr[0] &- '0'.ord.to_u8
        y1 = ptr[1] &- '0'.ord.to_u8
        y2 = ptr[2] &- '0'.ord.to_u8
        y3 = ptr[3] &- '0'.ord.to_u8
        m0 = ptr[5] &- '0'.ord.to_u8
        m1 = ptr[6] &- '0'.ord.to_u8
        d0 = ptr[8] &- '0'.ord.to_u8
        d1 = ptr[9] &- '0'.ord.to_u8
        h0 = ptr[11] &- '0'.ord.to_u8
        h1 = ptr[12] &- '0'.ord.to_u8
        mi0 = ptr[14] &- '0'.ord.to_u8
        mi1 = ptr[15] &- '0'.ord.to_u8
        s0 = ptr[17] &- '0'.ord.to_u8
        s1 = ptr[18] &- '0'.ord.to_u8

        if y0 <= 9_u8 && y1 <= 9_u8 && y2 <= 9_u8 && y3 <= 9_u8 &&
           m0 <= 9_u8 && m1 <= 9_u8 && d0 <= 9_u8 && d1 <= 9_u8 &&
           h0 <= 9_u8 && h1 <= 9_u8 && mi0 <= 9_u8 && mi1 <= 9_u8 &&
           s0 <= 9_u8 && s1 <= 9_u8
          year = y0.to_i32 * 1000 + y1.to_i32 * 100 + y2.to_i32 * 10 + y3.to_i32
          month = m0.to_i32 * 10 + m1.to_i32
          day = d0.to_i32 * 10 + d1.to_i32
          hour = h0.to_i32 * 10 + h1.to_i32
          minute = mi0.to_i32 * 10 + mi1.to_i32
          second = s0.to_i32 * 10 + s1.to_i32

          if year >= 1 && month >= 1 && month <= 12 && day >= 1 && day <= 31 &&
             hour <= 23 && minute <= 59 && second <= 59
            pos = 19
            ns = 0_i32
            frac_ok = true
            if pos < len && ptr[pos] == '.'.ord.to_u8
              pos += 1
              frac_digits = 0
              scale = 100_000_000_i32
              while pos < len
                fd = ptr[pos] &- '0'.ord.to_u8
                break if fd > 9_u8
                if scale > 0
                  ns += fd.to_i32 * scale
                  scale //= 10
                end
                frac_digits += 1
                pos += 1
              end
              frac_ok = frac_digits > 0
            end

            if frac_ok && pos == len - 1 && (ptr[pos] == 'Z'.ord.to_u8 || ptr[pos] == 'z'.ord.to_u8)
              max_day = case month
                        when 4, 6, 9, 11 then 30
                        when 2
                          ((year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)) ? 29 : 28
                        else
                          31
                        end
              if day <= max_day
                # Howard Hinnant's civil-to-days algorithm (0001-01-01 epoch = -719162 days from 1970-01-01)
                y = year - (month <= 2 ? 1 : 0)
                era = y // 400
                yoe = y - era * 400
                doy = (153 * (month + (month > 2 ? -3 : 9)) + 2) // 5 + day - 1
                doe = yoe * 365 + yoe // 4 - yoe // 100 + doy
                days_since_unix = era.to_i64 * 146097_i64 + doe.to_i64 - 719468_i64
                secs = 62_135_596_800_i64 + days_since_unix * 86400_i64 + hour.to_i64 * 3600_i64 + minute.to_i64 * 60_i64 + second.to_i64
                return Time.utc(seconds: secs, nanoseconds: ns)
              end
            end
          end
        end
      end

      Time.parse_rfc3339(String.new(Slice.new(ptr, len)))
    rescue Time::Format::Error | ArgumentError
      nil
    end

    # Creates a new `GCSObjectStore` targeting `bucket`.
    #
    # ### Endpoint & Emulator Resolution
    # When `endpoint` is `nil`, the store inspects `GCS_EMULATOR_HOST` and then
    # `STORAGE_EMULATOR_HOST`. If either is set, requests target that emulator
    # (prepending `http://` when no scheme is present); otherwise requests
    # target `DEFAULT_ENDPOINT` (`https://storage.googleapis.com`).
    #
    # ### Credentials Resolution
    # When `credentials_provider` is `nil`, defaults to
    # `GCSCredentialsProviderChain.default(emulator_host: ...)`.
    #
    # ### Options
    # - `bucket`: Non-empty GCS bucket name.
    # - `prefix`: Optional object key prefix (leading/trailing `/` stripped).
    # - `endpoint`: Custom GCS JSON API base URL.
    # - `credentials_provider`: Custom `GCSCredentialsProvider`.
    # - `connect_timeout`, `read_timeout`, `write_timeout`: HTTP client timeouts.
    # - `max_pool_size`, `max_active_connections`: Keep-alive pool sizing.
    # - `max_retries`, `base_backoff_ms`: Retry budget and base backoff delay.
    # - `multipart_threshold`, `multipart_chunk_size`: Resumable upload threshold
    #   and chunk size in bytes.
    # - `use_tls`: Override TLS enablement (inferred from endpoint scheme when `nil`).
    # - `tls_context`, `ca_certificates_path`: Custom OpenSSL TLS configuration.
    # - `range_chunk_size`, `range_max_cached_chunks`: `RangeReadIO` read-ahead
    #   chunk size and per-reader LRU cache capacity.
    #
    # Raises `ArgumentError` if `bucket` is empty, `max_retries < 0`,
    # `multipart_threshold <= 0`, or `multipart_chunk_size <= 0`.
    #
    # ```
    # store = ObjectStore::GCS.new(
    #   bucket: "analytics-lake",
    #   prefix: "warehouse",
    #   credentials_provider: ObjectStore::ServiceAccountGCSCredentialsProvider.from_file("/etc/gcp/sa.json"),
    #   max_retries: 5,
    # )
    # ```
    def initialize(
      @bucket : String,
      prefix : String = "",
      endpoint : String? = nil,
      credentials_provider : GCSCredentialsProvider? = nil,
      @connect_timeout : Time::Span = DEFAULT_CONNECT_TIMEOUT,
      @read_timeout : Time::Span = DEFAULT_READ_TIMEOUT,
      @write_timeout : Time::Span = DEFAULT_WRITE_TIMEOUT,
      max_pool_size : Int32 = DEFAULT_MAX_POOL_SIZE,
      max_active_connections : Int32 = DEFAULT_MAX_ACTIVE_CONNECTIONS,
      @max_retries : Int32 = DEFAULT_MAX_RETRIES,
      @base_backoff_ms : Int32 = DEFAULT_BASE_BACKOFF_MS,
      @multipart_threshold : Int64 = DEFAULT_MULTIPART_THRESHOLD,
      @multipart_chunk_size : Int64 = DEFAULT_MULTIPART_CHUNK_SIZE,
      use_tls : Bool? = nil,
      tls_context : OpenSSL::SSL::Context::Client? = nil,
      ca_certificates_path : String? = nil,
      @range_chunk_size : Int32 = RangeReadIO::DEFAULT_CHUNK_SIZE,
      @range_max_cached_chunks : Int32 = RangeReadIO::DEFAULT_MAX_CACHED_CHUNKS,
    )
      raise ArgumentError.new("bucket must not be empty") if @bucket.empty?
      raise ArgumentError.new("max_retries must be non-negative") if @max_retries < 0
      raise ArgumentError.new("multipart_threshold must be positive") if @multipart_threshold <= 0_i64
      raise ArgumentError.new("multipart_chunk_size must be positive") if @multipart_chunk_size <= 0_i64

      @prefix = prefix.strip('/')
      @prefix_with_slash = @prefix.empty? ? "" : "#{@prefix}/"

      emulator_host = ENV["GCS_EMULATOR_HOST"]? || ENV["STORAGE_EMULATOR_HOST"]?
      resolved_endpoint = if ep = endpoint
                            ep
                          elsif emulator_host && !emulator_host.empty?
                            emulator_host.includes?("://") ? emulator_host : "http://#{emulator_host}"
                          else
                            DEFAULT_ENDPOINT
                          end

      @credentials_provider = credentials_provider || GCSCredentialsProviderChain.default(emulator_host: emulator_host)

      parsed = URI.parse(resolved_endpoint)
      inferred_scheme = parsed.scheme || "https"
      scheme = case use_tls
               when true  then "https"
               when false then "http"
               else            inferred_scheme
               end
      host = parsed.host || raise Error.new("Invalid GCS endpoint URI: #{resolved_endpoint.inspect}")
      @base_uri = URI.new(scheme: scheme, host: host, port: parsed.port)
      @base_path = parsed.path.rstrip('/')
      @endpoint = "#{@base_uri}#{@base_path}"
      @use_tls = @base_uri.scheme == "https"

      default_port = @use_tls ? 443 : 80
      port = @base_uri.port
      @host_header = (port && port != default_port) ? "#{host}:#{port}" : host

      @tls_param = if @use_tls
                     ctx = tls_context || OpenSSL::SSL::Context::Client.new
                     if ca_path = ca_certificates_path
                       if File.directory?(ca_path)
                         ctx.ca_certificates_path = ca_path
                       else
                         ctx.ca_certificates = ca_path
                       end
                     end
                     ctx
                   else
                     false
                   end

      @connection_pool = GCSConnectionPool.new(
        host: host,
        port: port,
        tls: @tls_param,
        connect_timeout: @connect_timeout,
        read_timeout: @read_timeout,
        write_timeout: @write_timeout,
        max_pool_size: max_pool_size,
        max_active_connections: max_active_connections,
      )
    end

    # Closes all pooled HTTP connections held by this store.
    def close : Nil
      @connection_pool.close
    end

    # Yields a streaming seekable `RangeReadIO` for `path` and closes it when
    # the block returns. Never buffers the entire object in memory.
    #
    # ```
    # store.open_read("data/events.parquet") do |io|
    #   io.seek(-8, IO::Seek::End)
    #   tail = Bytes.new(8)
    #   io.read_fully(tail)
    # end
    # ```
    def open_read(path : String, &)
      io = open_read_io(path)
      begin
        yield io
      ensure
        io.close
      end
    end

    # Returns a streaming seekable `RangeReadIO` for `path` configured with
    # `#range_chunk_size` and `#range_max_cached_chunks`. The caller is
    # responsible for closing the returned `IO`.
    def open_read_io(path : String) : IO
      RangeReadIO.new(
        self,
        path,
        chunk_size: @range_chunk_size,
        max_cached_chunks: @range_max_cached_chunks,
      )
    end

    # Starts a streaming GCS Resumable Upload (`GCSResumableUpload`) implementing
    # `MultipartUpload` with `#multipart_chunk_size` chunks.
    #
    # ```
    # upload = store.put_multipart("exports/archive.bin")
    # upload.put_part(part1)
    # upload.put_part(part2)
    # upload.complete
    # ```
    def put_multipart(path : String) : MultipartUpload
      GCSResumableUpload.new(
        store: self,
        path: path,
        chunk_size: @multipart_chunk_size.to_i32,
      )
    end

    # Yields a write-only `GCSWriteIO` for `path`, committing the object when
    # the block returns or aborting the upload if an exception is raised.
    #
    # Uses a single-shot media upload if total bytes remain below
    # `#multipart_threshold`, and seamlessly spills to a `GCSResumableUpload`
    # once `#multipart_threshold` is reached.
    #
    # ```
    # store.open_write("exports/output.ndjson") do |io|
    #   io << %({"ok":true}\n)
    # end
    # ```
    def open_write(path : String, &) : Nil
      writer = GCSWriteIO.new(
        store: self,
        path: path,
        chunk_size: @multipart_chunk_size.to_i32,
        single_put_threshold: @multipart_threshold,
      )
      begin
        yield writer
        writer.close
      rescue ex
        begin
          writer.abort unless writer.aborted?
        rescue
        end
        raise ex
      end
    end

    # Downloads and returns the full contents of `path`.
    #
    # Raises `ObjectStore::NotFoundError` on HTTP 404 or `ObjectStore::Error`
    # on other failures.
    def get(path : String) : Bytes
      resource = "#{object_metadata_resource(path)}?alt=media"
      execute_authed("GET", resource) do |resp|
        unless resp.success?
          body = read_body_string(resp)
          if resp.status_code == 404
            raise NotFoundError.new("GCSObjectStore GET #{path.inspect} failed (404): #{body}")
          end
          raise Error.new("GCSObjectStore GET #{path.inspect} failed (#{resp.status_code}): #{body}")
        end
        read_body_bytes(resp)
      end
    end

    # Downloads and returns the contents of `path`, or `nil` if the object does
    # not exist (HTTP 404).
    def get_if_exists(path : String) : Bytes?
      resource = "#{object_metadata_resource(path)}?alt=media"
      execute_authed("GET", resource) do |resp|
        if resp.status_code == 404
          drain_response_body_quietly(resp)
          nil
        elsif resp.success?
          read_body_bytes(resp)
        else
          body = read_body_string(resp)
          raise Error.new("GCSObjectStore GET #{path.inspect} failed (#{resp.status_code}): #{body}")
        end
      end
    end

    # Performs a conditional GET of `path` using `GetOptions` (`if_match` /
    # `if_none_match`).
    #
    # Raises `ObjectStore::NotModifiedError` on HTTP 304,
    # `ObjectStore::PreconditionFailedError` on HTTP 412,
    # `ObjectStore::NotFoundError` on HTTP 404, or `ObjectStore::Error` on other
    # failures.
    #
    # ```
    # meta = store.head("state/cursor.json")
    # bytes = store.get_opts(
    #   "state/cursor.json",
    #   ObjectStore::GetOptions.new(if_match: meta.e_tag),
    # )
    # ```
    def get_opts(path : String, options : GetOptions) : Bytes
      resource = "#{object_metadata_resource(path)}?alt=media"
      headers = HTTP::Headers.new
      if im = options.if_match
        headers["If-Match"] = im
      end
      if inm = options.if_none_match
        headers["If-None-Match"] = inm
      end

      execute_authed("GET", resource, headers: headers) do |resp|
        case resp.status_code
        when 200..299
          read_body_bytes(resp)
        when 304
          drain_response_body_quietly(resp)
          raise NotModifiedError.new("GCSObjectStore GET #{path.inspect} not modified (304)")
        when 412
          body = read_body_string(resp)
          raise PreconditionFailedError.new("GCSObjectStore GET #{path.inspect} precondition failed (412): #{body}")
        when 404
          body = read_body_string(resp)
          raise NotFoundError.new("GCSObjectStore GET #{path.inspect} failed (404): #{body}")
        else
          body = read_body_string(resp)
          raise Error.new("GCSObjectStore GET #{path.inspect} failed (#{resp.status_code}): #{body}")
        end
      end
    end

    # Fetches up to `length` bytes starting at `offset` using an HTTP `Range`
    # request.
    #
    # Returns `Bytes.empty` if `length <= 0` or `offset` is past the end of the
    # object (HTTP 416). Raises `ObjectStore::NotFoundError` on HTTP 404.
    #
    # ```
    # header = store.get_range("data/file.parquet", offset: 0_i64, length: 4_i64)
    # ```
    def get_range(path : String, offset : Int64, length : Int64) : Bytes
      return Bytes.empty if length <= 0_i64
      start = offset < 0_i64 ? 0_i64 : offset
      end_byte = (length - 1_i64 > Int64::MAX - start) ? Int64::MAX : (start + length - 1_i64)

      resource = "#{object_metadata_resource(path)}?alt=media"
      headers = HTTP::Headers.new
      headers["Range"] = "bytes=#{start}-#{end_byte}"

      execute_authed("GET", resource, headers: headers) do |resp|
        case resp.status_code
        when 206
          read_body_bytes(resp)
        when 200
          data = read_body_bytes(resp)
          if start >= data.size.to_i64
            Bytes.empty
          else
            actual_len = Math.min(Math.min(length, data.size.to_i64 - start), Int32::MAX.to_i64).to_i32
            result = Bytes.new(actual_len)
            data[start.to_i32, actual_len].copy_to(result)
            result
          end
        when 416
          drain_response_body_quietly(resp)
          Bytes.empty
        when 404
          body = read_body_string(resp)
          raise NotFoundError.new("GCSObjectStore range GET #{path.inspect} failed (404): #{body}")
        else
          body = read_body_string(resp)
          raise Error.new("GCSObjectStore range GET #{path.inspect} failed (#{resp.status_code}): #{body}")
        end
      end
    end

    # Fetches GCS JSON object metadata for `path` and returns `ObjectMeta`
    # (`path`, `size`, `last_modified`, `e_tag`, and GCS generation as `version`).
    #
    # Raises `ObjectStore::NotFoundError` on HTTP 404.
    def head(path : String) : ObjectMeta
      resource = object_metadata_resource(path)
      body = execute_authed("GET", resource) do |resp|
        text = read_body_string(resp)
        if resp.status_code == 404
          raise NotFoundError.new("GCSObjectStore HEAD #{path.inspect} failed (404): #{text}")
        end
        unless resp.success?
          raise Error.new("GCSObjectStore HEAD #{path.inspect} failed (#{resp.status_code}): #{text}")
        end
        text
      end
      GCSObjectStore.parse_object_meta(body, fallback_path: full_key(path), strip_prefix: @prefix_with_slash)
    end

    # Returns the byte size of `path` via `#head`. Raises
    # `ObjectStore::NotFoundError` if the object does not exist.
    def head_size(path : String) : Int64
      head(path).size
    end

    # Returns `true` if `path` exists in the bucket, or `false` on HTTP 404.
    # Uses a lightweight `?fields=name` metadata query.
    def exists?(path : String) : Bool
      resource = "#{object_metadata_resource(path)}?fields=name"
      execute_authed("GET", resource) do |resp|
        if resp.status_code == 404
          drain_response_body_quietly(resp)
          false
        elsif resp.success?
          drain_response_body_quietly(resp)
          true
        else
          body = read_body_string(resp)
          raise Error.new("GCSObjectStore exists? #{path.inspect} failed (#{resp.status_code}): #{body}")
        end
      end
    end

    # Uploads `data` to `path`, overwriting any existing object.
    #
    # Uses a resumable upload when `data.size >= multipart_threshold`, or a
    # single-shot media upload otherwise.
    def put(path : String, data : Bytes) : Nil
      if data.size.to_i64 >= @multipart_threshold && data.size > 0
        put_via_resumable(path, data)
      else
        put_single_object(path, data)
      end
    end

    # Atomically creates `path` with `data` only if it does not already exist
    # (`ifGenerationMatch=0`).
    #
    # Returns `true` if created, or `false` if the object already exists.
    def put_if_absent(path : String, data : Bytes) : Bool
      if data.size.to_i64 >= @multipart_threshold && data.size > 0
        begin
          put_via_resumable(path, data, if_generation_match: "0")
          true
        rescue PreconditionFailedError
          false
        end
      else
        begin
          put_single_object(path, data, if_generation_match: "0")
          true
        rescue PreconditionFailedError
          false
        end
      end
    end

    # Uploads `data` to `path` with conditional write semantics (`PutMode`) and
    # returns the resulting `ObjectMeta`.
    #
    # - `PutMode::Overwrite`: unconditionally overwrites the object.
    # - `PutMode::Create`: sets `ifGenerationMatch=0`; raises
    #   `ObjectStore::PreconditionFailedError` if the object already exists.
    # - `PutMode.update(cond)`: passes `ifGenerationMatch=<cond>` when `cond` is
    #   a numeric GCS generation string (such as `ObjectMeta#version`), or an
    #   `If-Match` header otherwise (such as `ObjectMeta#e_tag`); raises
    #   `ObjectStore::PreconditionFailedError` on mismatch.
    #
    # ```
    # meta = store.put_opts("state.json", %({"v":1}).to_slice, ObjectStore::PutMode::Create)
    # next_meta = store.put_opts(
    #   "state.json",
    #   %({"v":2}).to_slice,
    #   ObjectStore::PutMode.update(meta.version.not_nil!),
    # )
    # ```
    def put_opts(path : String, data : Bytes, mode : PutMode = PutMode::Overwrite) : ObjectMeta
      case mode.kind
      when .overwrite?
        put_single_object_meta(path, data)
      when .create?
        put_single_object_meta(path, data, if_generation_match: "0")
      when .update?
        cond = mode.e_tag.not_nil!
        if numeric_generation?(cond)
          put_single_object_meta(path, data, if_generation_match: cond)
        else
          put_single_object_meta(path, data, if_match: cond)
        end
      else
        raise ArgumentError.new("Unsupported PutMode: #{mode.kind}")
      end
    end

    # Lists all object paths under `prefix` (automatically following
    # `nextPageToken` pagination) and returns them sorted lexicographically.
    #
    # When `max_results` is provided, sets the `maxResults` page size parameter
    # on each GCS `objects.list` request (must be positive).
    def list(prefix : String = "", max_results : Int32? = nil) : Array(String)
      if mr = max_results
        raise ArgumentError.new("max_results must be positive") if mr <= 0
      end

      full_prefix = full_list_prefix(prefix)
      keys = [] of String
      page_token : String? = nil

      loop do
        params = URI::Params.new
        params["prefix"] = full_prefix unless full_prefix.empty?
        params["maxResults"] = max_results.to_s if max_results
        params["pageToken"] = page_token if page_token
        resource = "#{bucket_objects_resource}?#{params}"

        json_body = execute_authed("GET", resource) do |resp|
          body = read_body_string(resp)
          unless resp.success?
            raise Error.new("GCSObjectStore LIST #{prefix.inspect} failed (#{resp.status_code}): #{body}")
          end
          body
        end

        page = GCSObjectStore.parse_list_json(json_body, strip_prefix: @prefix_with_slash)
        page.items.each { |item| keys << item.path }
        page_token = page.next_page_token
        break unless page_token && !page_token.empty?
      end

      keys.sort!
    end

    # Lists objects and `"/"`-delimited directory prefixes directly under
    # `prefix`, automatically following pagination and returning a `ListResult`
    # with sorted `objects` and `common_prefixes`.
    #
    # ```
    # res = store.list_with_delimiter("warehouse/")
    # res.objects.each { |obj| puts "#{obj.path} (#{obj.size} bytes)" }
    # res.common_prefixes.each { |dir| puts "dir: #{dir}" }
    # ```
    def list_with_delimiter(prefix : String = "") : ListResult
      full_prefix = full_list_prefix(prefix)
      objects = [] of ObjectMeta
      common_prefixes = Set(String).new
      page_token : String? = nil

      loop do
        params = URI::Params.new
        params["prefix"] = full_prefix unless full_prefix.empty?
        params["delimiter"] = "/"
        params["pageToken"] = page_token if page_token
        resource = "#{bucket_objects_resource}?#{params}"

        json_body = execute_authed("GET", resource) do |resp|
          body = read_body_string(resp)
          unless resp.success?
            raise Error.new("GCSObjectStore LIST #{prefix.inspect} failed (#{resp.status_code}): #{body}")
          end
          body
        end

        page = GCSObjectStore.parse_list_json(json_body, strip_prefix: @prefix_with_slash)
        objects.concat(page.items)
        page.prefixes.each { |p| common_prefixes << p }
        page_token = page.next_page_token
        break unless page_token && !page_token.empty?
      end

      objects.sort_by!(&.path)
      ListResult.new(objects: objects, common_prefixes: common_prefixes.to_a.sort!)
    end

    # Deletes `path`. Succeeds idempotently if the object does not exist (HTTP 404).
    def delete(path : String) : Nil
      resource = object_metadata_resource(path)
      execute_authed("DELETE", resource) do |resp|
        unless resp.success? || resp.status_code == 404
          body = read_body_string(resp)
          raise Error.new("GCSObjectStore DELETE #{path.inspect} failed (#{resp.status_code}): #{body}")
        end
        drain_response_body_quietly(resp)
        nil
      end
    end

    # Deletes all objects in `paths` concurrently using up to
    # `DEFAULT_DELETE_CONCURRENCY` fibers and returns `paths.size`.
    #
    # Cancels remaining workers and re-raises the first error if any deletion
    # fails.
    def delete_many(paths : Array(String)) : Int32
      return 0 if paths.empty?
      if paths.size == 1
        delete(paths[0])
        return 1
      end

      worker_count = Math.min(DEFAULT_DELETE_CONCURRENCY, paths.size)
      next_idx = Atomic(Int32).new(0)
      cancelled = Atomic(Bool).new(false)
      error_mutex = Sync::Mutex.new
      first_error : Exception? = nil

      WaitGroup.wait do |wg|
        worker_count.times do
          wg.spawn do
            begin
              loop do
                break if cancelled.get
                idx = next_idx.add(1)
                break if idx >= paths.size
                delete(paths[idx])
              end
            rescue ex
              cancelled.set(true)
              error_mutex.synchronize { first_error ||= ex }
            end
          end
        end
      end

      if err = first_error
        raise err
      end
      paths.size
    end

    # Copies `from` to `to` within the same bucket using the native server-side
    # GCS rewrite API (`POST /storage/v1/b/{bucket}/o/{src}/rewriteTo/...`),
    # following multi-step `rewriteToken` responses automatically.
    #
    # Raises `ObjectStore::NotFoundError` if `from` does not exist.
    def copy(from : String, to : String) : Nil
      rewrite_object(from, to, if_generation_match: nil)
    end

    # Copies `from` to `to` server-side only if `to` does not already exist
    # (`ifGenerationMatch=0`).
    #
    # Raises `ObjectStore::PreconditionFailedError` if `to` already exists, or
    # `ObjectStore::NotFoundError` if `from` does not exist.
    def copy_if_not_exists(from : String, to : String) : Nil
      rewrite_object(from, to, if_generation_match: "0")
    end

    # Renames `from` to `to` by performing a server-side `#copy` followed by
    # `#delete` of `from`.
    #
    # If `from` and `to` resolve to the same key, verifies that the object
    # exists via `#head_size` and returns without modifying it.
    def rename(from : String, to : String) : Nil
      if full_key(from) == full_key(to)
        head_size(from)
        return
      end
      copy(from, to)
      delete(from)
    end

    # --- Protected primitives for `GCSResumableUpload` & `GCSWriteIO` ---

    # :nodoc:
    protected def put_single_object(
      path : String,
      data : Bytes,
      content_type : String = "application/octet-stream",
      if_generation_match : String? = nil,
      if_match : String? = nil,
    ) : Nil
      put_single_object_meta(
        path,
        data,
        content_type: content_type,
        if_generation_match: if_generation_match,
        if_match: if_match,
      )
      nil
    end

    # :nodoc:
    protected def put_single_object_meta(
      path : String,
      data : Bytes,
      content_type : String = "application/octet-stream",
      if_generation_match : String? = nil,
      if_match : String? = nil,
    ) : ObjectMeta
      params = URI::Params.new
      params["uploadType"] = "media"
      params["name"] = full_key(path)
      params["ifGenerationMatch"] = if_generation_match if if_generation_match
      resource = "#{upload_objects_resource}?#{params}"

      headers = HTTP::Headers.new
      headers["Content-Type"] = content_type
      headers["If-Match"] = if_match if if_match

      resp_body = execute_authed("POST", resource, headers: headers, body: data) do |resp|
        body = read_body_string(resp)
        if (if_generation_match || if_match) && (resp.status_code == 412 || resp.status_code == 409)
          raise PreconditionFailedError.new("GCSObjectStore PUT #{path.inspect} precondition failed (#{resp.status_code}): #{body}")
        end
        if resp.status_code == 404
          raise NotFoundError.new("GCSObjectStore PUT #{path.inspect} failed (404): #{body}")
        end
        unless resp.success?
          raise Error.new("GCSObjectStore PUT #{path.inspect} failed (#{resp.status_code}): #{body}")
        end
        body
      end

      if resp_body.strip.empty?
        ObjectMeta.new(path: path.lstrip('/'), size: data.size.to_i64)
      else
        GCSObjectStore.parse_object_meta(resp_body, fallback_path: full_key(path), strip_prefix: @prefix_with_slash)
      end
    end

    # :nodoc:
    protected def initiate_resumable_upload(
      path : String,
      content_type : String = "application/octet-stream",
      if_generation_match : String? = nil,
    ) : String
      params = URI::Params.new
      params["uploadType"] = "resumable"
      params["name"] = full_key(path)
      params["ifGenerationMatch"] = if_generation_match if if_generation_match
      resource = "#{upload_objects_resource}?#{params}"

      headers = HTTP::Headers.new
      headers["X-Upload-Content-Type"] = content_type
      headers["Content-Type"] = "application/json; charset=UTF-8"
      metadata_body = %({"name":#{full_key(path).to_json}}).to_slice

      execute_authed("POST", resource, headers: headers, body: metadata_body) do |resp|
        if if_generation_match && (resp.status_code == 412 || resp.status_code == 409)
          body = read_body_string(resp)
          raise PreconditionFailedError.new("GCSObjectStore ResumableUpload init #{path.inspect} precondition failed (#{resp.status_code}): #{body}")
        end
        unless resp.success?
          body = read_body_string(resp)
          raise Error.new("GCSObjectStore ResumableUpload init #{path.inspect} failed (#{resp.status_code}): #{body}")
        end
        drain_response_body_quietly(resp)
        location = resp.headers["Location"]?
        if location.nil? || location.empty?
          raise Error.new("GCSObjectStore ResumableUpload init #{path.inspect} missing Location header")
        end
        location
      end
    end

    # :nodoc:
    protected def upload_resumable_chunk(
      session_uri : String,
      chunk : Bytes,
      start_offset : Int64,
      total_size : Int64?,
      content_type : String = "application/octet-stream",
      final : Bool = false,
    ) : Nil
      if chunk.empty?
        headers = HTTP::Headers.new
        headers["Content-Type"] = content_type
        total_str = total_size ? total_size.to_s : "*"
        headers["Content-Range"] = "bytes */#{total_str}"

        execute_session_uri("PUT", session_uri, headers: headers, body: chunk) do |resp|
          status = resp.status_code
          if status == 308 && !final
            drain_response_body_quietly(resp)
            nil
          elsif (200..299).includes?(status)
            drain_response_body_quietly(resp)
            nil
          elsif status == 412 || status == 409
            body = read_body_string(resp)
            raise PreconditionFailedError.new("GCSObjectStore ResumableUpload chunk precondition failed (#{status}): #{body}")
          else
            body = read_body_string(resp)
            raise Error.new("GCSObjectStore ResumableUpload chunk failed (#{status}): #{body}")
          end
        end
        return
      end

      chunk_end = start_offset + chunk.size.to_i64 - 1_i64
      cur_offset = start_offset
      rel_pos = 0
      total_str = total_size ? total_size.to_s : "*"

      loop do
        slice = rel_pos == 0 ? chunk : chunk[rel_pos, chunk.size - rel_pos]
        end_byte = cur_offset + slice.size.to_i64 - 1_i64

        headers = HTTP::Headers.new
        headers["Content-Type"] = content_type
        headers["Content-Range"] = "bytes #{cur_offset}-#{end_byte}/#{total_str}"

        next_offset = execute_session_uri("PUT", session_uri, headers: headers, body: slice) do |resp|
          status = resp.status_code
          if (200..299).includes?(status)
            drain_response_body_quietly(resp)
            nil
          elsif status == 308
            range_hdr = resp.headers["Range"]?
            drain_response_body_quietly(resp)
            committed_end = parse_resumable_range_end(range_hdr)
            if committed_end.nil?
              if final
                raise Error.new("GCSObjectStore ResumableUpload final chunk returned 308 without Range header")
              end
              nil
            elsif committed_end >= chunk_end
              if final
                raise Error.new("GCSObjectStore ResumableUpload final chunk returned 308 despite committing all bytes")
              end
              nil
            elsif committed_end < cur_offset
              raise Error.new("GCSObjectStore ResumableUpload made no progress (Range ended at #{committed_end}, expected >= #{cur_offset})")
            else
              committed_end + 1_i64
            end
          elsif status == 412 || status == 409
            body = read_body_string(resp)
            raise PreconditionFailedError.new("GCSObjectStore ResumableUpload chunk precondition failed (#{status}): #{body}")
          else
            body = read_body_string(resp)
            raise Error.new("GCSObjectStore ResumableUpload chunk failed (#{status}): #{body}")
          end
        end

        return unless next_offset
        rel_pos = (next_offset - start_offset).to_i32
        cur_offset = next_offset
      end
    end

    private def parse_resumable_range_end(header : String?) : Int64?
      return nil unless header
      if m = header.strip.match(/\Abytes=0-(\d+)\z/)
        m[1].to_i64?
      else
        nil
      end
    end

    # :nodoc:
    protected def abort_resumable_upload(session_uri : String) : Nil
      execute_session_uri("DELETE", session_uri) do |resp|
        status = resp.status_code
        unless resp.success? || status == 404 || status == 499
          body = read_body_string(resp)
          raise Error.new("GCSObjectStore ResumableUpload abort failed (#{status}): #{body}")
        end
        drain_response_body_quietly(resp)
        nil
      end
    end

    private def put_via_resumable(
      path : String,
      data : Bytes,
      if_generation_match : String? = nil,
    ) : Nil
      upload = GCSResumableUpload.new(
        store: self,
        path: path,
        chunk_size: @multipart_chunk_size.to_i32,
        if_generation_match: if_generation_match,
      )
      begin
        upload.put_part(data)
        upload.complete
      rescue ex
        upload.abort unless upload.closed?
        raise ex
      end
    end

    private def rewrite_object(from : String, to : String, if_generation_match : String?) : Nil
      enc_bucket = URI.encode_path_segment(@bucket)
      enc_from = GCSObjectStore.encode_object_name(full_key(from))
      enc_to = GCSObjectStore.encode_object_name(full_key(to))
      base = "#{@base_path}/storage/v1/b/#{enc_bucket}/o/#{enc_from}/rewriteTo/b/#{enc_bucket}/o/#{enc_to}"

      rewrite_token : String? = nil
      loop do
        params = URI::Params.new
        params["ifGenerationMatch"] = if_generation_match if if_generation_match
        params["rewriteToken"] = rewrite_token if rewrite_token
        resource = params.empty? ? base : "#{base}?#{params}"

        resp_body = execute_authed("POST", resource, body: Bytes.empty) do |resp|
          body = read_body_string(resp)
          if if_generation_match && (resp.status_code == 412 || resp.status_code == 409)
            raise PreconditionFailedError.new("GCSObjectStore rewrite #{from.inspect} -> #{to.inspect} precondition failed (#{resp.status_code}): #{body}")
          end
          if resp.status_code == 404
            raise NotFoundError.new("GCSObjectStore rewrite source #{from.inspect} not found (404): #{body}")
          end
          unless resp.success?
            raise Error.new("GCSObjectStore rewrite #{from.inspect} -> #{to.inspect} failed (#{resp.status_code}): #{body}")
          end
          body
        end

        break if resp_body.strip.empty?
        parsed = JSON.parse(resp_body)
        done = parsed["done"]?.try(&.as_bool?)
        break if done.nil? || done
        rewrite_token = parsed["rewriteToken"]?.try(&.as_s?)
        if rewrite_token.nil? || rewrite_token.empty?
          raise Error.new("GCSObjectStore rewrite #{from.inspect} -> #{to.inspect} returned done=false without rewriteToken")
        end
      end
    end

    private def full_key(path : String) : String
      clean = path.lstrip('/')
      @prefix_with_slash.empty? ? clean : "#{@prefix_with_slash}#{clean}"
    end

    private def full_list_prefix(prefix : String) : String
      clean = prefix.lstrip('/')
      @prefix_with_slash.empty? ? clean : "#{@prefix_with_slash}#{clean}"
    end

    private def bucket_objects_resource : String
      "#{@base_path}/storage/v1/b/#{URI.encode_path_segment(@bucket)}/o"
    end

    private def upload_objects_resource : String
      "#{@base_path}/upload/storage/v1/b/#{URI.encode_path_segment(@bucket)}/o"
    end

    private def object_metadata_resource(path : String) : String
      encoded = GCSObjectStore.encode_object_name(full_key(path))
      "#{bucket_objects_resource}/#{encoded}"
    end

    private def numeric_generation?(value : String) : Bool
      return false if value.empty?
      value.each_byte do |b|
        return false unless b >= '0'.ord.to_u8 && b <= '9'.ord.to_u8
      end
      true
    end

    private def execute_session_uri(
      method : String,
      session_uri : String,
      headers : HTTP::Headers? = nil,
      body : Bytes? = nil,
      &block : HTTP::Client::Response -> T
    ) : T forall T
      parsed = URI.parse(session_uri)
      if parsed.host.nil?
        execute_authed(method, session_uri, headers: headers, body: body) { |resp| yield resp }
      elsif same_origin?(parsed)
        execute_authed(method, parsed.request_target, headers: headers, body: body) { |resp| yield resp }
      else
        execute_direct(parsed, method, headers: headers, body: body) { |resp| yield resp }
      end
    end

    private def same_origin?(uri : URI) : Bool
      uri_scheme = uri.scheme || @base_uri.scheme
      return false unless uri_scheme == @base_uri.scheme
      return false unless uri.host == @base_uri.host
      default_port = uri_scheme == "https" ? 443 : 80
      (uri.port || default_port) == (@base_uri.port || default_port)
    end

    private def execute_direct(
      uri : URI,
      method : String,
      headers : HTTP::Headers? = nil,
      body : Bytes? = nil,
      &block : HTTP::Client::Response -> T
    ) : T forall T
      host = uri.host.not_nil!
      scheme = uri.scheme || "https"
      tls : Bool | OpenSSL::SSL::Context::Client = scheme == "https" ? (@tls_param || true) : false
      default_port = scheme == "https" ? 443 : 80
      port = uri.port
      host_hdr = (port && port != default_port) ? "#{host}:#{port}" : host
      resource = uri.request_target

      attempt = 0
      auth_retried = false
      loop do
        req_headers = headers ? headers.dup : HTTP::Headers.new
        req_headers["Host"] = host_hdr
        apply_auth_header(req_headers)
        req_body = if b = body
                     req_headers["Content-Length"] = b.size.to_s
                     IO::Memory.new(b, writable: false)
                   else
                     nil
                   end

        request = HTTP::Request.new(method, resource, req_headers, req_body)
        client = HTTP::Client.new(host, port: port, tls: tls)
        client.connect_timeout = @connect_timeout
        client.read_timeout = @read_timeout
        client.write_timeout = @write_timeout
        client.compress = false

        should_retry = false
        should_retry_auth = false
        retry_after : Time::Span? = nil
        user_error : Exception? = nil

        begin
          result = client.exec(request) do |resp|
            begin
              if resp.status_code == 401 && !auth_retried
                drain_response_body_quietly(resp)
                auth_retried = true
                should_retry_auth = true
                nil
              elsif attempt < @max_retries && retryable_status?(resp.status_code)
                retry_after = parse_retry_after(resp.headers["Retry-After"]?)
                drain_response_body_quietly(resp)
                should_retry = true
                nil
              else
                val = yield resp
                drain_response_body_quietly(resp)
                val
              end
            rescue ex : Exception
              user_error = ex
              nil
            end
          end

          if err = user_error
            raise err
          end

          if should_retry_auth
            @credentials_provider.invalidate
            next
          end

          if should_retry
            sleep_backoff(attempt, retry_after)
            attempt += 1
            next
          end

          return result.as(T)
        rescue ex : IO::Error | IO::TimeoutError | Socket::Error | OpenSSL::SSL::Error
          if attempt < @max_retries
            sleep_backoff(attempt, nil)
            attempt += 1
            next
          end
          raise ex
        ensure
          client.close rescue nil
        end
      end
    end

    private def apply_auth_header(headers : HTTP::Headers) : Nil
      if auth = @credentials_provider.authorization_header
        headers["Authorization"] = auth
      end
    end

    private def execute_authed(
      method : String,
      resource : String,
      headers : HTTP::Headers? = nil,
      body : Bytes? = nil,
      &block : HTTP::Client::Response -> T
    ) : T forall T
      attempt = 0
      auth_retried = false

      loop do
        req_headers = headers ? headers.dup : HTTP::Headers.new
        req_headers["Host"] = @host_header
        apply_auth_header(req_headers)
        req_body = if b = body
                     req_headers["Content-Length"] = b.size.to_s
                     IO::Memory.new(b, writable: false)
                   else
                     nil
                   end

        request = HTTP::Request.new(method, resource, req_headers, req_body)

        client = @connection_pool.checkout
        reusable = false
        retry_after : Time::Span? = nil
        should_retry = false
        should_retry_auth = false
        handled_client = false
        user_error : Exception? = nil

        begin
          result = client.exec(request) do |resp|
            begin
              if resp.status_code == 401 && !auth_retried
                drained = HttpTransport.drain_body_quietly(resp)
                auth_retried = true
                should_retry_auth = true
                reusable = resp.keep_alive? && drained
                nil
              elsif attempt < @max_retries && retryable_status?(resp.status_code)
                retry_after = parse_retry_after(resp.headers["Retry-After"]?)
                drained = HttpTransport.drain_body_quietly(resp)
                should_retry = true
                reusable = resp.keep_alive? && drained && resp.status_code < 500
                nil
              else
                val = yield resp
                drained = HttpTransport.drain_body_quietly(resp)
                reusable = resp.keep_alive? && drained
                val
              end
            rescue ex : ObjectStore::Error
              user_error = ex
              drained = HttpTransport.drain_body_quietly(resp)
              reusable = resp.keep_alive? && drained
              nil
            rescue ex : Exception
              user_error = ex
              reusable = false
              nil
            end
          end

          handled_client = true
          if reusable
            @connection_pool.checkin(client)
          else
            @connection_pool.discard(client)
          end

          if err = user_error
            raise err
          end

          if should_retry_auth
            @credentials_provider.invalidate
            next
          end

          if should_retry
            sleep_backoff(attempt, retry_after)
            attempt += 1
            next
          end

          return result.as(T)
        rescue ex : IO::Error | IO::TimeoutError | Socket::Error | OpenSSL::SSL::Error
          unless handled_client
            handled_client = true
            @connection_pool.discard(client)
          end
          if attempt < @max_retries
            sleep_backoff(attempt, nil)
            attempt += 1
            next
          end
          raise ex
        ensure
          unless handled_client
            @connection_pool.discard(client)
          end
        end
      end
    end

    private def read_body_string(resp : HTTP::Client::Response) : String
      HttpTransport.read_body_string(resp)
    end

    private def read_body_bytes(resp : HTTP::Client::Response) : Bytes
      HttpTransport.read_body_bytes(resp)
    end

    private def drain_response_body_quietly(resp : HTTP::Client::Response) : Bool
      HttpTransport.drain_body_quietly(resp)
    end

    private def retryable_status?(status_code : Int32) : Bool
      HttpTransport.retryable_status?(status_code)
    end

    private def parse_retry_after(header : String?) : Time::Span?
      HttpTransport.parse_retry_after(header, max_backoff_ms: DEFAULT_MAX_BACKOFF_MS)
    end

    private def sleep_backoff(attempt : Int32, retry_after : Time::Span?) : Nil
      return if retry_after.nil? && @base_backoff_ms <= 0
      HttpTransport.sleep_backoff(
        attempt,
        base_backoff_ms: @base_backoff_ms.to_i64,
        max_backoff_ms: DEFAULT_MAX_BACKOFF_MS,
        retry_after: retry_after,
      )
    end
  end

  # Short alias for `GCSObjectStore`.
  #
  # ```
  # store = ObjectStore::GCS.from_uri("gs://analytics-lake/warehouse")
  # ```
  alias GCS = GCSObjectStore
end
