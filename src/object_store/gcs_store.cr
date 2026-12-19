require "http/client"
require "json"
require "openssl"
require "uri"
require "object-store"
require "./gcs/jwt"
require "./gcs/credentials"
require "./gcs/connection_pool"
require "./gcs/multipart"

module ObjectStore
  # Standalone, pure-Crystal Google Cloud Storage (GCS) JSON API `ObjectStore`
  # implementation with:
  # - Pluggable OAuth2 authentication (`ServiceAccountGCSCredentialsProvider`,
  #   `MetadataServerGCSCredentialsProvider`, `StaticGCSCredentialsProvider`,
  #   `AnonymousGCSCredentialsProvider`, `GCSCredentialsProviderChain`)
  # - Streaming `RangeReadIO` for `open_read` / `open_read_io`
  # - Atomic conditional reads (`get_opts` 304/412) and writes (`put_if_absent`,
  #   `put_opts` with `ifGenerationMatch=0` / `ifGenerationMatch` / `If-Match`)
  # - Paginated `list` and `list_with_delimiter` via GCS JSON Objects API
  # - Native server-side rewrite `copy` / `copy_if_not_exists` and `rename`
  # - Streaming resumable uploads (`uploadType=resumable`, `Content-Range`,
  #   `DELETE` abort on failure) via `put_multipart` and `open_write`
  # - Pooled keep-alive `HTTP::Client` connections with timeouts & exponential
  #   backoff + jitter retries on 408/429/5xx and transient network errors
  class GCSObjectStore
    include ObjectStore

    DEFAULT_ENDPOINT               = "https://storage.googleapis.com"
    DEFAULT_CONNECT_TIMEOUT        = 10.seconds
    DEFAULT_READ_TIMEOUT           = 60.seconds
    DEFAULT_WRITE_TIMEOUT          = 60.seconds
    DEFAULT_MAX_POOL_SIZE          =         32
    DEFAULT_MAX_ACTIVE_CONNECTIONS =         64
    DEFAULT_MAX_RETRIES            =          4
    DEFAULT_BASE_BACKOFF_MS        =        100
    DEFAULT_MAX_BACKOFF_MS         = 30_000_i64
    DEFAULT_MULTIPART_THRESHOLD    = 16_i64 * 1024 * 1024 # 16 MiB
    DEFAULT_MULTIPART_CHUNK_SIZE   = 8_i64 * 1024 * 1024  # 8 MiB
    DEFAULT_DELETE_CONCURRENCY     = 16

    RETRIABLE_STATUS_CODES = {408, 429, 500, 502, 503, 504}

    # Parsed page from a GCS JSON `objects.list` response.
    struct ListPage
      getter items : Array(ObjectMeta)
      getter prefixes : Array(String)
      getter next_page_token : String?

      def initialize(
        @items : Array(ObjectMeta),
        @prefixes : Array(String),
        @next_page_token : String?,
      )
      end
    end

    getter bucket : String
    getter prefix : String
    getter endpoint : String
    getter credentials_provider : GCSCredentialsProvider
    getter connection_pool : GCSConnectionPool
    getter max_retries : Int32
    getter base_backoff_ms : Int32
    getter multipart_threshold : Int64
    getter multipart_chunk_size : Int64
    getter? use_tls : Bool
    getter range_chunk_size : Int32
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
      prefix = parsed.path.strip('/')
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
    def self.encode_object_name(name : String) : String
      URI.encode_path_segment(name)
    end

    # Parses a GCS JSON object metadata document into `ObjectMeta`.
    def self.parse_object_meta(json_body : String, fallback_path : String = "", strip_prefix : String = "") : ObjectMeta
      parsed = JSON.parse(json_body)
      parse_object_meta_any(parsed, fallback_path: fallback_path, strip_prefix: strip_prefix)
    end

    # Parses a GCS JSON `objects.list` response page into `ListPage`.
    def self.parse_list_json(json_body : String, strip_prefix : String = "") : ListPage
      items = [] of ObjectMeta
      prefixes = [] of String
      next_page_token : String? = nil

      pull = JSON::PullParser.new(json_body)
      pull.read_object do |key|
        case key
        when "nextPageToken"
          val = pull.read_string_or_null
          next_page_token = val if val && !val.empty?
        when "prefixes"
          if pull.kind.null?
            pull.read_null
          else
            pull.read_array do
              raw_prefix = pull.read_string
              prefixes << strip_store_prefix(raw_prefix, strip_prefix)
            end
          end
        when "items"
          if pull.kind.null?
            pull.read_null
          else
            pull.read_array do
              name = ""
              size = 0_i64
              etag : String? = nil
              generation : String? = nil
              updated : Time? = nil
              pull.read_object do |field|
                case field
                when "name"
                  name = pull.read_string_or_null || ""
                when "size"
                  size = read_json_int64(pull)
                when "etag"
                  etag = pull.read_string_or_null
                when "generation"
                  generation = read_json_string_or_int(pull)
                when "updated"
                  if ts = pull.read_string_or_null
                    updated = parse_rfc3339_quietly(ts)
                  end
                else
                  pull.skip
                end
              end
              items << ObjectMeta.new(
                path: strip_store_prefix(name, strip_prefix),
                size: size,
                last_modified: updated,
                e_tag: etag,
                version: generation,
              )
            end
          end
        else
          pull.skip
        end
      end

      ListPage.new(items: items, prefixes: prefixes, next_page_token: next_page_token)
    end

    private def self.read_json_int64(pull : JSON::PullParser) : Int64
      case pull.kind
      when .int?
        pull.read_int
      when .string?
        pull.read_string.to_i64? || 0_i64
      when .null?
        pull.read_null
        0_i64
      else
        pull.skip
        0_i64
      end
    end

    private def self.read_json_string_or_int(pull : JSON::PullParser) : String?
      case pull.kind
      when .string?
        pull.read_string
      when .int?
        pull.read_int.to_s
      when .null?
        pull.read_null
        nil
      else
        pull.skip
        nil
      end
    end

    private def self.parse_object_meta_any(
      obj : JSON::Any,
      fallback_path : String = "",
      strip_prefix : String = "",
    ) : ObjectMeta
      raw_name = obj["name"]?.try(&.as_s?) || fallback_path
      path = strip_store_prefix(raw_name, strip_prefix)
      size = if sz = obj["size"]?
               if i = sz.as_i64?
                 i
               elsif s = sz.as_s?
                 s.to_i64? || 0_i64
               else
                 0_i64
               end
             else
               0_i64
             end
      etag = obj["etag"]?.try(&.as_s?)
      generation = if g = obj["generation"]?
                     g.as_s? || g.as_i64?.try(&.to_s)
                   else
                     nil
                   end
      updated = obj["updated"]?.try(&.as_s?).try { |ts| parse_rfc3339_quietly(ts) }

      ObjectMeta.new(
        path: path,
        size: size,
        last_modified: updated,
        e_tag: etag,
        version: generation,
      )
    end

    private def self.strip_store_prefix(key : String, prefix_with_slash : String) : String
      if !prefix_with_slash.empty? && key.starts_with?(prefix_with_slash)
        key[prefix_with_slash.size..]
      else
        key
      end
    end

    private def self.parse_rfc3339_quietly(str : String) : Time?
      return nil if str.empty?
      Time.parse_rfc3339(str)
    rescue Time::Format::Error
      nil
    end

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

    def close : Nil
      @connection_pool.close
    end

    # Streaming seekable `IO` backed by `RangeReadIO` (never buffers whole object).
    def open_read(path : String, &)
      io = open_read_io(path)
      begin
        yield io
      ensure
        io.close
      end
    end

    def open_read_io(path : String) : IO
      RangeReadIO.new(
        self,
        path,
        chunk_size: @range_chunk_size,
        max_cached_chunks: @range_max_cached_chunks,
      )
    end

    # Starts a streaming GCS Resumable Upload implementing `MultipartUpload`.
    def put_multipart(path : String) : MultipartUpload
      GCSResumableUpload.new(
        store: self,
        path: path,
        chunk_size: @multipart_chunk_size.to_i32,
      )
    end

    # Streaming write that performs a single media upload for small payloads and
    # seamlessly spills to Resumable Upload once `@multipart_threshold` is reached.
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

    def head_size(path : String) : Int64
      head(path).size
    end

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

    def put(path : String, data : Bytes) : Nil
      if data.size.to_i64 >= @multipart_threshold && data.size > 0
        put_via_resumable(path, data)
      else
        put_single_object(path, data)
      end
    end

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

    def delete_many(paths : Array(String)) : Int32
      return 0 if paths.empty?
      if paths.size == 1
        delete(paths[0])
        return 1
      end

      worker_count = Math.min(DEFAULT_DELETE_CONCURRENCY, paths.size)
      next_idx = Atomic(Int32).new(0)
      cancelled = Atomic(Bool).new(false)
      done = Channel(Exception?).new(worker_count)

      worker_count.times do
        spawn do
          err : Exception? = nil
          begin
            loop do
              break if cancelled.get
              idx = next_idx.add(1)
              break if idx >= paths.size
              delete(paths[idx])
            end
          rescue ex
            cancelled.set(true)
            err = ex
          ensure
            done.send(err)
          end
        end
      end

      first_error : Exception? = nil
      worker_count.times do
        if err = done.receive
          first_error ||= err
        end
      end
      raise first_error if first_error
      paths.size
    end

    # Server-side native GCS rewrite/copy API:
    # `POST /storage/v1/b/{bucket}/o/{src}/rewriteTo/b/{bucket}/o/{dst}`
    def copy(from : String, to : String) : Nil
      rewrite_object(from, to, if_generation_match: nil)
    end

    def copy_if_not_exists(from : String, to : String) : Nil
      rewrite_object(from, to, if_generation_match: "0")
    end

    def rename(from : String, to : String) : Nil
      if from == to
        head_size(from)
        return
      end
      copy(from, to)
      delete(from)
    end

    # --- Protected primitives for `GCSResumableUpload` & `GCSWriteIO` ---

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
        if (if_generation_match || if_match) && (resp.status_code == 412 || resp.status_code == 409 || resp.status_code == 404)
          raise PreconditionFailedError.new("GCSObjectStore PUT #{path.inspect} precondition failed (#{resp.status_code}): #{body}")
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

    protected def upload_resumable_chunk(
      session_uri : String,
      chunk : Bytes,
      start_offset : Int64,
      total_size : Int64?,
      content_type : String = "application/octet-stream",
      final : Bool = false,
    ) : Nil
      headers = HTTP::Headers.new
      headers["Content-Type"] = content_type
      if chunk.empty?
        total_str = total_size ? total_size.to_s : "*"
        headers["Content-Range"] = "bytes */#{total_str}"
      else
        end_byte = start_offset + chunk.size.to_i64 - 1_i64
        total_str = total_size ? total_size.to_s : "*"
        headers["Content-Range"] = "bytes #{start_offset}-#{end_byte}/#{total_str}"
      end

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
    end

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
        break unless rewrite_token && !rewrite_token.empty?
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
      headers : HTTP::Headers = HTTP::Headers.new,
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
      headers : HTTP::Headers = HTTP::Headers.new,
      body : Bytes? = nil,
      &block : HTTP::Client::Response -> T
    ) : T forall T
      host = uri.host.not_nil!
      scheme = uri.scheme || "https"
      tls : Bool | OpenSSL::SSL::Context::Client = scheme == "https" ? @tls_param : false
      default_port = scheme == "https" ? 443 : 80
      port = uri.port
      host_hdr = (port && port != default_port) ? "#{host}:#{port}" : host
      resource = uri.request_target

      attempt = 0
      loop do
        req_headers = headers.dup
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
        retry_after : Time::Span? = nil
        user_error : Exception? = nil

        begin
          result = client.exec(request) do |resp|
            begin
              if attempt < @max_retries && retriable_status?(resp.status_code)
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
      headers : HTTP::Headers = HTTP::Headers.new,
      body : Bytes? = nil,
      &block : HTTP::Client::Response -> T
    ) : T forall T
      attempt = 0

      loop do
        req_headers = headers.dup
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
        handled_client = false
        user_error : Exception? = nil

        begin
          result = client.exec(request) do |resp|
            begin
              if attempt < @max_retries && retriable_status?(resp.status_code)
                retry_after = parse_retry_after(resp.headers["Retry-After"]?)
                drained = drain_response_body_quietly(resp)
                should_retry = true
                reusable = resp.keep_alive? && drained && resp.status_code < 500
                nil
              else
                val = yield resp
                drained = drain_response_body_quietly(resp)
                reusable = resp.keep_alive? && drained
                val
              end
            rescue ex : Exception
              user_error = ex
              reusable = false
              nil
            end
          end

          handled_client = true
          if reusable && user_error.nil?
            @connection_pool.checkin(client)
          else
            @connection_pool.discard(client)
          end

          if err = user_error
            raise err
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
      if io = resp.body_io?
        io.gets_to_end
      else
        ""
      end
    end

    private def read_body_bytes(resp : HTTP::Client::Response) : Bytes
      if io = resp.body_io?
        io.getb_to_end
      else
        Bytes.empty
      end
    end

    private def drain_response_body_quietly(resp : HTTP::Client::Response) : Bool
      if io = resp.body_io?
        io.skip_to_end
      end
      true
    rescue
      false
    end

    private def retriable_status?(status_code : Int32) : Bool
      RETRIABLE_STATUS_CODES.includes?(status_code)
    end

    private def parse_retry_after(header : String?) : Time::Span?
      return nil unless header
      if secs = header.strip.to_i64?
        secs > 0 ? secs.seconds : nil
      else
        nil
      end
    end

    private def sleep_backoff(attempt : Int32, retry_after : Time::Span?) : Nil
      if ra = retry_after
        sleep(ra)
        return
      end
      return if @base_backoff_ms <= 0
      exp_ms = @base_backoff_ms.to_i64 * (1_i64 << Math.min(attempt, 10))
      capped_ms = Math.min(exp_ms, DEFAULT_MAX_BACKOFF_MS)
      jittered_ms = (capped_ms * 0.5 + Random.rand * capped_ms * 0.5).to_i64
      sleep(jittered_ms.milliseconds) if jittered_ms > 0
    end
  end

  alias GCS = GCSObjectStore
end
