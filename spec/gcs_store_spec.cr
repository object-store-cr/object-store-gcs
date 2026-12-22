require "./spec_helper"
require "http/server"
require "json"
require "base64"
require "sync"

private TEST_RSA_PRIVATE_KEY_PEM = <<-PEM
-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDlV7xCoo1mv4ET
1MlT7pPPp1IhmG1J3+Ta/j1E10kBlHJbg+naMqcRtO4r6WGiajOO3Aj2ldqh+yTW
TSng7CTafg4tHBUx4Rc9yYgGUFtf173EBZpEU7PZy5sLkZV6po74TcAzuI0Ma4LW
r4aVcNpElz6EigkwhdgQvfvO3Ib9UANuEv4uZAe/3jvsJaMNGMvy4Mhx8XCaS/pI
bzVORx1ifzKmuP/KgI2C+QSvP9u/ESj2pehaNMx3blqKlfcCzobzOu4fm7jDmRim
Vc5vP/u1aC9mjXUlrqjGMsSOLoTDzVf0UG7R8iQp180xewTQ3lGVDtkzLCQqHFL8
QUg/yNz1AgMBAAECggEACUCk47tTIRYQyxAGn1A8vl/tvFU984EI5pzjM+fLlji6
9F46DQeGHfzCrxrXSYonUlgmNGyPSYGsVsj+K4jbY8U6JS/A2yZNnbyHtFmBljhJ
+6KOOrt1wg+ozaqt8SjPE81vN6b2ac3clXS3ZUgMRkAj0Y0QGdkMgoBnrEzRVV7V
czcRj9uUbfssFLB21YV2oNkWLQXLeX8oAxUsRFg7YnPCQUBT5jFkzCWB7V8rHEj9
300GUBNQsaA58he7QqvoFcX4Dl9jwZoKMUfAS6HOPCixZ/ueSDKqPdBLj6Im11IB
yxYPmClzSfx2hcrLNt8NKKODkXUFlg6SRhgN0rDs8QKBgQD8g4yblrwxz84/pAtr
n4ldxp15qY8En5N1mNt3HrVLVDjvuUFdp3z5wJ3CWEau96xUyEe/uSf1xwgoGKsf
oP0DNMI8NpcXHzB0ip68ndvaRSIrLfpLyFpy+0fneoOFvkQ2GWnmaDdcV9LXPiLy
paistRUoobMZEG5dreNXs0yLpwKBgQDogksN4SFq5N6ZiR1cam7iIv7aAO6SxvTK
Ln6BO+omObvuA0r7vpSFquVSU8TYA80wVAq8FLFc/P5xvICXojCFhJDqzx+JJZci
0Y3dNLjETFvwynwXkSJmi4sRwWVua0+0iGvjmUPvYPRCB1sSZRV+80ZaftNgAab0
d5TxceI2AwKBgQCSlF5btv1ZwPJNuRE0ETDxMakaBZZSrbswiWHkXPwKVUKTzasn
DWGbrPcm6I1nZbgwou4bWgTbRAT1GZTEUHRulwKlZ17/eghrrkgE33HO21DBVfg0
Y4I1uq37rf+I9HCuIsR5jkeMoCJw9c3dotIuJxO4OV04kHQwhw8wSpGFgwKBgF/U
9CJwXFm2o5kczqE8rR8/1VL9d1e/8T00FKgnjcbbnP3pFYrVbln5qjNYm5V9W6FD
wnjq/n+ZNzahv07AZsdhcGmXnSPl/nk3bgVyqYUfA/YnPyZnh4pEkblrwObWDDAY
2n8guMN9bq+YYI0gZM/CbYj3JSA5DhtM/nLVwasJAoGAGfbwxy4H27pAQIIDXmQU
sXupQ9UkK6rCRkcsFqzE9XAHZvjO1M65sqm34n8f0yl+XqeZZAkY53i9wkocmlja
s3eSgv4ziIYzf+OMHedx00rg8hOru5+9uRqvkPUb74k1yKtfCNZZENL02vDMmjF+
JFcAqfj099zcQYu9h7yUrDo=
-----END PRIVATE KEY-----
PEM

private class MockGCSObject
  property data : Bytes
  property generation : Int64
  property etag : String
  property updated : Time

  def initialize(@data : Bytes, @generation : Int64, @etag : String, @updated : Time = Time.utc)
  end

  def to_meta_json(bucket : String, name : String) : String
    JSON.build do |json|
      json.object do
        json.field "kind", "storage#object"
        json.field "bucket", bucket
        json.field "name", name
        json.field "generation", @generation.to_s
        json.field "size", @data.size.to_s
        json.field "etag", @etag
        json.field "updated", @updated.to_rfc3339
      end
    end
  end
end

private class MockResumableSession
  property bucket : String
  property name : String
  property if_generation_match : String?
  property buffer : IO::Memory = IO::Memory.new
  property chunks_received : Int32 = 0
  property aborted : Bool = false

  def initialize(@bucket : String, @name : String, @if_generation_match : String?)
  end
end

private class MockGCSServer
  getter port : Int32
  getter expected_auth : String?
  property list_page_size : Int32 = 1000
  property fail_next_statuses : Array(Int32) = [] of Int32
  property multistep_rewrite : Bool = false
  property partial_resumable_max_bytes : Int32? = nil
  getter request_count : Int32 = 0
  getter aborted_sessions : Array(String) = [] of String
  getter last_auth_header : String? = nil

  @server : HTTP::Server
  @mutex = Sync::Mutex.new
  @objects = Hash(String, MockGCSObject).new
  @sessions = Hash(String, MockResumableSession).new
  @next_gen : Int64 = 100_i64
  @next_session_id : Int32 = 0
  @rewrite_tokens = Hash(String, {String, String, String?}).new

  def initialize(@expected_auth : String? = nil)
    @server = HTTP::Server.new do |ctx|
      handle(ctx)
    end
    addr = @server.bind_tcp("127.0.0.1", 0)
    @port = addr.port
    spawn { @server.listen }
  end

  def endpoint : String
    "http://127.0.0.1:#{@port}"
  end

  def close : Nil
    @server.close
  rescue
  end

  private def handle(ctx : HTTP::Server::Context) : Nil
    req = ctx.request
    resp = ctx.response

    @mutex.synchronize do
      @request_count += 1
      @last_auth_header = req.headers["Authorization"]?

      if exp = @expected_auth
        if req.headers["Authorization"]? != exp
          resp.status_code = 401
          resp.content_type = "application/json"
          resp.print(%({"error":{"code":401,"message":"Unauthorized"}}))
          return
        end
      end

      unless @fail_next_statuses.empty?
        status = @fail_next_statuses.shift
        resp.status_code = status
        resp.content_type = "application/json"
        resp.print(%({"error":{"code":#{status},"message":"Transient error"}}))
        return
      end
    end

    path = req.path
    params = req.query_params

    # Resumable upload chunk / abort: /upload/sessions/{id}
    if path.starts_with?("/upload/sessions/")
      session_id = path["/upload/sessions/".size..]
      handle_resumable_session(req, resp, session_id)
      return
    end

    # Upload endpoint: POST /upload/storage/v1/b/{bucket}/o
    if req.method == "POST" && (m = path.match(/\A\/upload\/storage\/v1\/b\/([^\/]+)\/o\z/))
      bucket = URI.decode(m[1])
      upload_type = params["uploadType"]? || ""
      name = params["name"]? || ""
      if_gen = params["ifGenerationMatch"]?

      case upload_type
      when "media"
        body = req.body.try(&.getb_to_end) || Bytes.empty
        handle_media_upload(req, resp, bucket, name, body, if_gen)
      when "resumable"
        req.body.try(&.skip_to_end)
        handle_resumable_init(resp, bucket, name, if_gen)
      else
        resp.status_code = 400
        resp.print("Unsupported uploadType")
      end
      return
    end

    # Rewrite endpoint: POST /storage/v1/b/{src_b}/o/{src_o}/rewriteTo/b/{dst_b}/o/{dst_o}
    if req.method == "POST" && (m = path.match(/\A\/storage\/v1\/b\/([^\/]+)\/o\/([^\/]+)\/rewriteTo\/b\/([^\/]+)\/o\/([^\/]+)\z/))
      req.body.try(&.skip_to_end)
      src_bucket = URI.decode(m[1])
      src_name = URI.decode(m[2])
      dst_bucket = URI.decode(m[3])
      dst_name = URI.decode(m[4])
      handle_rewrite(resp, src_bucket, src_name, dst_bucket, dst_name, params["ifGenerationMatch"]?, params["rewriteToken"]?)
      return
    end

    # Object endpoint: /storage/v1/b/{bucket}/o/{object}
    if m = path.match(/\A\/storage\/v1\/b\/([^\/]+)\/o\/([^\/]+)\z/)
      bucket = URI.decode(m[1])
      name = URI.decode(m[2])
      case req.method
      when "GET"
        if params["alt"]? == "media"
          handle_download(req, resp, bucket, name)
        else
          handle_metadata(resp, bucket, name)
        end
      when "DELETE"
        handle_delete(resp, bucket, name)
      else
        resp.status_code = 405
      end
      return
    end

    # List endpoint: GET /storage/v1/b/{bucket}/o
    if req.method == "GET" && (m = path.match(/\A\/storage\/v1\/b\/([^\/]+)\/o\z/))
      bucket = URI.decode(m[1])
      handle_list(resp, bucket, params["prefix"]? || "", params["delimiter"]?, params["pageToken"]?, params["maxResults"]?.try(&.to_i?))
      return
    end

    resp.status_code = 404
    resp.print("Not found: #{req.method} #{path}")
  end

  private def key_for(bucket : String, name : String) : String
    "#{bucket}/#{name}"
  end

  private def mock_etag_matches?(actual : String, expected : String) : Bool
    return true if expected == "*"
    actual.strip('"') == expected.strip('"')
  end

  private def check_write_preconditions(existing : MockGCSObject?, if_gen : String?, if_match : String?) : Bool
    if ig = if_gen
      if ig == "0"
        return false if existing
      else
        return false unless existing && existing.generation.to_s == ig
      end
    end
    if im = if_match
      return false unless existing && mock_etag_matches?(existing.etag, im)
    end
    true
  end

  private def handle_media_upload(
    req : HTTP::Request,
    resp : HTTP::Server::Response,
    bucket : String,
    name : String,
    body : Bytes,
    if_gen : String?,
  ) : Nil
    if_match = req.headers["If-Match"]?
    @mutex.synchronize do
      k = key_for(bucket, name)
      existing = @objects[k]?
      unless check_write_preconditions(existing, if_gen, if_match)
        resp.status_code = 412
        resp.content_type = "application/json"
        resp.print(%({"error":{"code":412,"message":"Precondition Failed"}}))
        return
      end

      @next_gen += 1_i64
      gen = @next_gen
      etag = "\"etag-#{gen}\""
      copy = Bytes.new(body.size)
      body.copy_to(copy)
      obj = MockGCSObject.new(copy, gen, etag, Time.utc)
      @objects[k] = obj
      resp.status_code = 200
      resp.content_type = "application/json"
      resp.print(obj.to_meta_json(bucket, name))
    end
  end

  private def handle_resumable_init(
    resp : HTTP::Server::Response,
    bucket : String,
    name : String,
    if_gen : String?,
  ) : Nil
    @mutex.synchronize do
      k = key_for(bucket, name)
      existing = @objects[k]?
      unless check_write_preconditions(existing, if_gen, nil)
        resp.status_code = 412
        resp.content_type = "application/json"
        resp.print(%({"error":{"code":412,"message":"Precondition Failed"}}))
        return
      end
      @next_session_id += 1
      sid = "sess-#{@next_session_id}"
      @sessions[sid] = MockResumableSession.new(bucket, name, if_gen)
      resp.status_code = 200
      resp.headers["Location"] = "#{endpoint}/upload/sessions/#{sid}"
    end
  end

  private def handle_resumable_session(
    req : HTTP::Request,
    resp : HTTP::Server::Response,
    sid : String,
  ) : Nil
    if req.method == "DELETE"
      req.body.try(&.skip_to_end)
      @mutex.synchronize do
        if sess = @sessions.delete(sid)
          sess.aborted = true
          @aborted_sessions << sid
        end
      end
      resp.status_code = 499
      return
    end

    if req.method == "PUT"
      body = req.body.try(&.getb_to_end) || Bytes.empty
      content_range = req.headers["Content-Range"]? || ""

      @mutex.synchronize do
        sess = @sessions[sid]?
        unless sess
          resp.status_code = 404
          return
        end

        if m = content_range.match(/\Abytes (?:(\d+)-(\d+)|\*)\/(\d+|\*)\z/)
          total_str = m[3]
          if total_str == "*"
            if (max_b = @partial_resumable_max_bytes) && body.size > max_b
              sess.buffer.write(body[0, max_b])
            else
              sess.buffer.write(body) unless body.empty?
            end
            sess.chunks_received += 1
            resp.status_code = 308
            resp.headers["Range"] = "bytes=0-#{sess.buffer.size - 1}" if sess.buffer.size > 0
            return
          else
            sess.buffer.write(body) unless body.empty?
            sess.chunks_received += 1
            # Final chunk
            expected_total = total_str.to_i64
            if sess.buffer.size.to_i64 != expected_total
              resp.status_code = 400
              resp.print("Size mismatch: got #{sess.buffer.size}, expected #{expected_total}")
              return
            end
            k = key_for(sess.bucket, sess.name)
            existing = @objects[k]?
            unless check_write_preconditions(existing, sess.if_generation_match, nil)
              @sessions.delete(sid)
              resp.status_code = 412
              return
            end
            @next_gen += 1_i64
            gen = @next_gen
            etag = "\"etag-#{gen}\""
            final_data = Bytes.new(sess.buffer.size)
            sess.buffer.to_slice.copy_to(final_data)
            obj = MockGCSObject.new(final_data, gen, etag, Time.utc)
            @objects[k] = obj
            @sessions.delete(sid)
            resp.status_code = 200
            resp.content_type = "application/json"
            resp.print(obj.to_meta_json(sess.bucket, sess.name))
            return
          end
        end

        resp.status_code = 400
        resp.print("Missing or invalid Content-Range: #{content_range}")
      end
      return
    end

    resp.status_code = 405
  end

  private def handle_download(
    req : HTTP::Request,
    resp : HTTP::Server::Response,
    bucket : String,
    name : String,
  ) : Nil
    obj = @mutex.synchronize { @objects[key_for(bucket, name)]? }
    unless obj
      resp.status_code = 404
      resp.print(%({"error":{"code":404,"message":"No such object"}}))
      return
    end

    if im = req.headers["If-Match"]?
      unless mock_etag_matches?(obj.etag, im)
        resp.status_code = 412
        resp.print(%({"error":{"code":412,"message":"Precondition Failed"}}))
        return
      end
    end

    if inm = req.headers["If-None-Match"]?
      if mock_etag_matches?(obj.etag, inm)
        resp.status_code = 304
        return
      end
    end

    resp.headers["ETag"] = obj.etag
    if range = req.headers["Range"]?
      if m = range.match(/\Abytes=(\d+)-(\d*)\z/)
        start = m[1].to_i64
        if start >= obj.data.size.to_i64
          resp.status_code = 416
          return
        end
        last = m[2].empty? ? (obj.data.size.to_i64 - 1_i64) : Math.min(m[2].to_i64, obj.data.size.to_i64 - 1_i64)
        len = (last - start + 1_i64).to_i32
        resp.status_code = 206
        resp.headers["Content-Range"] = "bytes #{start}-#{last}/#{obj.data.size}"
        resp.content_length = len
        resp.write(obj.data[start.to_i32, len])
        return
      end
    end

    resp.status_code = 200
    resp.content_length = obj.data.size
    resp.write(obj.data)
  end

  private def handle_metadata(resp : HTTP::Server::Response, bucket : String, name : String) : Nil
    obj = @mutex.synchronize { @objects[key_for(bucket, name)]? }
    unless obj
      resp.status_code = 404
      resp.print(%({"error":{"code":404,"message":"No such object"}}))
      return
    end
    resp.status_code = 200
    resp.content_type = "application/json"
    resp.print(obj.to_meta_json(bucket, name))
  end

  private def handle_delete(resp : HTTP::Server::Response, bucket : String, name : String) : Nil
    existed = @mutex.synchronize { !@objects.delete(key_for(bucket, name)).nil? }
    if existed
      resp.status_code = 204
    else
      resp.status_code = 404
    end
  end

  private def handle_rewrite(
    resp : HTTP::Server::Response,
    src_bucket : String,
    src_name : String,
    dst_bucket : String,
    dst_name : String,
    if_gen : String?,
    rewrite_token : String?,
  ) : Nil
    @mutex.synchronize do
      src = @objects[key_for(src_bucket, src_name)]?
      unless src
        resp.status_code = 404
        resp.print(%({"error":{"code":404,"message":"Source not found"}}))
        return
      end

      dst_key = key_for(dst_bucket, dst_name)
      unless check_write_preconditions(@objects[dst_key]?, if_gen, nil)
        resp.status_code = 412
        resp.print(%({"error":{"code":412,"message":"Precondition Failed"}}))
        return
      end

      if @multistep_rewrite && rewrite_token.nil?
        tok = "rw-token-1"
        @rewrite_tokens[tok] = {src_bucket, src_name, if_gen}
        resp.status_code = 200
        resp.content_type = "application/json"
        resp.print(%({"kind":"storage#rewriteResponse","done":false,"rewriteToken":"#{tok}"}))
        return
      end

      @next_gen += 1_i64
      copy = Bytes.new(src.data.size)
      src.data.copy_to(copy)
      obj = MockGCSObject.new(copy, @next_gen, "\"etag-#{@next_gen}\"", Time.utc)
      @objects[dst_key] = obj

      resp.status_code = 200
      resp.content_type = "application/json"
      resp.print(%({"kind":"storage#rewriteResponse","done":true,"resource":#{obj.to_meta_json(dst_bucket, dst_name)}}))
    end
  end

  private def handle_list(
    resp : HTTP::Server::Response,
    bucket : String,
    prefix : String,
    delimiter : String?,
    page_token : String?,
    max_results : Int32?,
  ) : Nil
    @mutex.synchronize do
      bucket_prefix = "#{bucket}/"
      all_matching = [] of {String, MockGCSObject}
      @objects.each do |k, obj|
        next unless k.starts_with?(bucket_prefix)
        name = k[bucket_prefix.size..]
        next unless name.starts_with?(prefix)
        all_matching << {name, obj}
      end
      all_matching.sort_by!(&.[0])

      items = [] of {String, MockGCSObject}
      prefixes_set = Set(String).new

      if delim = delimiter
        all_matching.each do |name, obj|
          suffix = name[prefix.size..]
          if idx = suffix.index(delim)
            prefixes_set << name[0, prefix.size + idx + delim.size]
          else
            items << {name, obj}
          end
        end
      else
        items = all_matching
      end

      page_limit = max_results || @list_page_size
      offset = page_token.try(&.to_i?) || 0
      page_items = items[offset, page_limit]? || [] of {String, MockGCSObject}
      next_offset = offset + page_items.size
      next_token = next_offset < items.size ? next_offset.to_s : nil

      sorted_prefixes = offset == 0 ? prefixes_set.to_a.sort! : [] of String

      json_str = JSON.build do |json|
        json.object do
          json.field "kind", "storage#objects"
          if next_token
            json.field "nextPageToken", next_token
          end
          unless sorted_prefixes.empty?
            json.field "prefixes" do
              json.array do
                sorted_prefixes.each { |p| json.string(p) }
              end
            end
          end
          json.field "items" do
            json.array do
              page_items.each do |name, obj|
                json.object do
                  json.field "name", name
                  json.field "size", obj.data.size.to_s
                  json.field "etag", obj.etag
                  json.field "generation", obj.generation.to_s
                  json.field "updated", obj.updated.to_rfc3339
                end
              end
            end
          end
        end
      end

      resp.status_code = 200
      resp.content_type = "application/json"
      resp.print(json_str)
    end
  end
end

describe ObjectStore::GCSObjectStore do
  it "performs full CRUD, get_if_exists, head, head_size, exists?, delete, and delete_many" do
    server = MockGCSServer.new(expected_auth: "Bearer test-token-123")
    store = ObjectStore::GCS.new(
      bucket: "analytics-lake",
      endpoint: server.endpoint,
      credentials_provider: ObjectStore::StaticGCSCredentialsProvider.new("test-token-123"),
    )

    begin
      store.exists?("dir/hello.txt").should be_false
      store.get_if_exists("dir/hello.txt").should be_nil
      expect_raises(ObjectStore::NotFoundError) { store.get("dir/hello.txt") }
      expect_raises(ObjectStore::NotFoundError) { store.head("dir/hello.txt") }

      payload = "hello world from gcs!".to_slice
      store.put("dir/hello.txt", payload)
      pool_after_put = store.connection_pool.created_count

      store.exists?("dir/hello.txt").should be_true
      store.get("dir/hello.txt").should eq(payload)
      store.get_if_exists("dir/hello.txt").should eq(payload)

      meta = store.head("dir/hello.txt")
      meta.path.should eq("dir/hello.txt")
      meta.size.should eq(payload.size.to_i64)
      meta.e_tag.should_not be_nil
      meta.version.should_not be_nil
      meta.last_modified.should_not be_nil
      store.head_size("dir/hello.txt").should eq(payload.size.to_i64)

      # Verify keep-alive connection pooling reused the connection across all subsequent requests
      store.connection_pool.created_count.should eq(pool_after_put)

      # delete & idempotent delete
      store.delete("dir/hello.txt")
      store.exists?("dir/hello.txt").should be_false
      store.delete("dir/hello.txt") # idempotent on 404

      # delete_many
      5.times { |i| store.put("batch/file-#{i}.bin", "v#{i}".to_slice) }
      deleted = store.delete_many((0...5).map { |i| "batch/file-#{i}.bin" })
      deleted.should eq(5)
      store.list("batch/").should be_empty
    ensure
      store.close
      server.close
    end
  end

  it "supports get_range, get_ranges, and streaming RangeReadIO via open_read / open_read_io" do
    server = MockGCSServer.new
    store = ObjectStore::GCSObjectStore.new(
      bucket: "lake",
      endpoint: server.endpoint,
      credentials_provider: ObjectStore::AnonymousGCSCredentialsProvider.new,
      range_chunk_size: 16,
      range_max_cached_chunks: 4,
    )

    begin
      content = Bytes.new(100) { |i| i.to_u8 }
      store.put("data/file.bin", content)

      store.get_range("data/file.bin", 10_i64, 20_i64).should eq(content[10, 20])
      store.get_range("data/file.bin", 90_i64, 50_i64).should eq(content[90, 10])
      store.get_range("data/file.bin", 200_i64, 10_i64).should eq(Bytes.empty)
      store.get_range("data/file.bin", 0_i64, 0_i64).should eq(Bytes.empty)

      ranges = store.get_ranges("data/file.bin", [{5_i64, 5_i64}, {80_i64, 10_i64}])
      ranges[0].should eq(content[5, 5])
      ranges[1].should eq(content[80, 10])

      store.open_read("data/file.bin") do |io|
        range_io = io.as(ObjectStore::RangeReadIO)
        range_io.size.should eq(100_i64)

        buf = Bytes.new(8)
        range_io.seek(-8, IO::Seek::End)
        range_io.read_fully(buf)
        buf.should eq(content[92, 8])

        range_io.seek(0, IO::Seek::Set)
        range_io.read_fully(buf)
        buf.should eq(content[0, 8])

        # Second read inside same 16-byte chunk hits LRU cache
        range_io.seek(4, IO::Seek::Set)
        small = Bytes.new(4)
        range_io.read_fully(small)
        small.should eq(content[4, 4])
        range_io.cache_hit_count.should be >= 1_i64
      end
    ensure
      store.close
      server.close
    end
  end

  it "supports atomic CAS via put_if_absent and put_opts (Create, Update by generation & ETag, 412)" do
    server = MockGCSServer.new
    store = ObjectStore::GCSObjectStore.new(
      bucket: "cas-bucket",
      endpoint: server.endpoint,
      credentials_provider: ObjectStore::AnonymousGCSCredentialsProvider.new,
    )

    begin
      store.put_if_absent("lock.json", "first".to_slice).should be_true
      store.put_if_absent("lock.json", "second".to_slice).should be_false
      String.new(store.get("lock.json")).should eq("first")

      # PutMode::Create fails when exists
      expect_raises(ObjectStore::PreconditionFailedError) do
        store.put_opts("lock.json", "collide".to_slice, ObjectStore::PutMode::Create)
      end

      # PutMode::Create succeeds on new key
      meta1 = store.put_opts("state.json", "v1".to_slice, ObjectStore::PutMode::Create)
      meta1.version.should_not be_nil
      meta1.e_tag.should_not be_nil

      # PutMode.update with generation succeeds
      meta2 = store.put_opts("state.json", "v2".to_slice, ObjectStore::PutMode.update(meta1.version.not_nil!))
      meta2.version.should_not eq(meta1.version)
      String.new(store.get("state.json")).should eq("v2")

      # Stale generation fails with PreconditionFailedError
      expect_raises(ObjectStore::PreconditionFailedError) do
        store.put_opts("state.json", "v3-stale".to_slice, ObjectStore::PutMode.update(meta1.version.not_nil!))
      end

      # PutMode.update with ETag succeeds
      meta3 = store.put_opts("state.json", "v3".to_slice, ObjectStore::PutMode.update(meta2.e_tag.not_nil!))
      String.new(store.get("state.json")).should eq("v3")

      # Stale ETag fails with PreconditionFailedError
      expect_raises(ObjectStore::PreconditionFailedError) do
        store.put_opts("state.json", "v4-stale".to_slice, ObjectStore::PutMode.update(meta1.e_tag.not_nil!))
      end
      meta3.size.should eq(2_i64)
    ensure
      store.close
      server.close
    end
  end

  it "supports conditional reads via get_opts (304 NotModifiedError and 412 PreconditionFailedError)" do
    server = MockGCSServer.new
    store = ObjectStore::GCSObjectStore.new(
      bucket: "cond-read",
      endpoint: server.endpoint,
      credentials_provider: ObjectStore::AnonymousGCSCredentialsProvider.new,
    )

    begin
      meta = store.put_opts("doc.txt", "hello".to_slice, ObjectStore::PutMode::Create)
      etag = meta.e_tag.not_nil!

      # Matching If-Match succeeds
      got = store.get_opts("doc.txt", ObjectStore::GetOptions.new(if_match: etag))
      String.new(got).should eq("hello")

      # Non-matching If-Match raises PreconditionFailedError (412)
      expect_raises(ObjectStore::PreconditionFailedError) do
        store.get_opts("doc.txt", ObjectStore::GetOptions.new(if_match: "\"wrong-etag\""))
      end

      # Matching If-None-Match raises NotModifiedError (304)
      expect_raises(ObjectStore::NotModifiedError) do
        store.get_opts("doc.txt", ObjectStore::GetOptions.new(if_none_match: etag))
      end

      # Non-matching If-None-Match succeeds
      got2 = store.get_opts("doc.txt", ObjectStore::GetOptions.new(if_none_match: "\"old-etag\""))
      String.new(got2).should eq("hello")
    ensure
      store.close
      server.close
    end
  end

  it "supports paginated list and list_with_delimiter" do
    server = MockGCSServer.new
    server.list_page_size = 2
    store = ObjectStore::GCSObjectStore.new(
      bucket: "list-bucket",
      endpoint: server.endpoint,
      credentials_provider: ObjectStore::AnonymousGCSCredentialsProvider.new,
    )

    begin
      keys = [
        "warehouse/README.md",
        "warehouse/events/2026/a.parquet",
        "warehouse/events/2026/b.parquet",
        "warehouse/users/part-0.parquet",
        "warehouse/manifest.json",
        "other/ignore.txt",
      ]
      keys.each { |k| store.put(k, k.to_slice) }

      listed = store.list("warehouse/")
      listed.should eq([
        "warehouse/README.md",
        "warehouse/events/2026/a.parquet",
        "warehouse/events/2026/b.parquet",
        "warehouse/manifest.json",
        "warehouse/users/part-0.parquet",
      ])

      delim = store.list_with_delimiter("warehouse/")
      delim.objects.map(&.path).should eq(["warehouse/README.md", "warehouse/manifest.json"])
      delim.common_prefixes.should eq(["warehouse/events/", "warehouse/users/"])
    ensure
      store.close
      server.close
    end
  end

  it "supports native GCS rewrite copy (including multi-step rewriteToken), copy_if_not_exists, and rename" do
    server = MockGCSServer.new
    server.multistep_rewrite = true
    store = ObjectStore::GCSObjectStore.new(
      bucket: "rw-bucket",
      endpoint: server.endpoint,
      credentials_provider: ObjectStore::AnonymousGCSCredentialsProvider.new,
    )

    begin
      store.put("src/a.txt", "rewrite-data".to_slice)
      store.copy("src/a.txt", "dst/b.txt")
      String.new(store.get("dst/b.txt")).should eq("rewrite-data")
      store.exists?("src/a.txt").should be_true

      expect_raises(ObjectStore::PreconditionFailedError) do
        store.copy_if_not_exists("src/a.txt", "dst/b.txt")
      end

      store.copy_if_not_exists("src/a.txt", "dst/c.txt")
      String.new(store.get("dst/c.txt")).should eq("rewrite-data")

      store.rename("dst/c.txt", "dst/d.txt")
      store.exists?("dst/c.txt").should be_false
      String.new(store.get("dst/d.txt")).should eq("rewrite-data")
    ensure
      store.close
      server.close
    end
  end

  it "supports streaming resumable multipart upload, open_write spillover, and DELETE abort on failure" do
    server = MockGCSServer.new
    store = ObjectStore::GCSObjectStore.new(
      bucket: "resumable-bucket",
      endpoint: server.endpoint,
      credentials_provider: ObjectStore::AnonymousGCSCredentialsProvider.new,
      multipart_threshold: 64_i64,
      multipart_chunk_size: 32_i64,
    )

    begin
      # Explicit put_multipart streaming across multiple 32-byte chunks
      payload = Bytes.new(110) { |i| (i & 0xff).to_u8 }
      store.put_multipart("multi/stream.bin") do |up|
        up.put_part(payload[0, 20])
        up.put_part(payload[20, 50])
        up.put_part(payload[70, 40])
      end
      store.get("multi/stream.bin").should eq(payload)

      # open_write spilling over multipart_threshold
      store.open_write("multi/open_write.bin") do |io|
        io.write(payload[0, 40])
        io.write(payload[40, 70])
      end
      store.get("multi/open_write.bin").should eq(payload)

      # Abort sends DELETE to session URI and does not commit object
      expect_raises(Exception, "simulated failure") do
        store.put_multipart("multi/aborted.bin") do |up|
          up.put_part(Bytes.new(80, 0x42_u8))
          raise "simulated failure"
        end
      end
      store.exists?("multi/aborted.bin").should be_false
      server.aborted_sessions.size.should eq(1)
    ensure
      store.close
      server.close
    end
  end

  it "retries transient HTTP 503 and 429 responses with backoff" do
    server = MockGCSServer.new
    server.fail_next_statuses = [503, 429]
    store = ObjectStore::GCSObjectStore.new(
      bucket: "retry-bucket",
      endpoint: server.endpoint,
      credentials_provider: ObjectStore::AnonymousGCSCredentialsProvider.new,
      max_retries: 3,
      base_backoff_ms: 5,
    )

    begin
      store.put("resilient.txt", "ok".to_slice)
      String.new(store.get("resilient.txt")).should eq("ok")
      server.request_count.should be >= 4
    ensure
      store.close
      server.close
    end
  end

  it "signs valid RS256 Service Account JWTs and exchanges them for OAuth2 tokens with refresh" do
    received_grant : String? = nil
    received_assertion : String? = nil
    token_calls = 0

    oauth_server = HTTP::Server.new do |ctx|
      body = ctx.request.body.try(&.gets_to_end) || ""
      params = URI::Params.parse(body)
      received_grant = params["grant_type"]?
      received_assertion = params["assertion"]?
      token_calls += 1

      ctx.response.status_code = 200
      ctx.response.content_type = "application/json"
      ctx.response.print(%({"access_token":"sa-token-#{token_calls}","token_type":"Bearer","expires_in":3600}))
    end
    addr = oauth_server.bind_tcp("127.0.0.1", 0)
    spawn { oauth_server.listen }

    begin
      sa_json = JSON.build do |json|
        json.object do
          json.field "type", "service_account"
          json.field "client_email", "querious@demo-project.iam.gserviceaccount.com"
          json.field "private_key_id", "key-id-42"
          json.field "private_key", TEST_RSA_PRIVATE_KEY_PEM
          json.field "token_uri", "http://127.0.0.1:#{addr.port}/token"
        end
      end

      provider = ObjectStore::ServiceAccountGCSCredentialsProvider.from_json(sa_json)
      tok1 = provider.access_token
      tok1.access_token.should eq("sa-token-1")
      tok1.authorization_header.should eq("Bearer sa-token-1")
      provider.refresh_count.should eq(1_i64)

      # Cached call should not hit OAuth2 server again
      tok2 = provider.access_token
      tok2.access_token.should eq("sa-token-1")
      token_calls.should eq(1)

      # Verify grant type and RS256 cryptographic signature of the JWT assertion
      received_grant.should eq("urn:ietf:params:oauth:grant-type:jwt-bearer")
      jwt = received_assertion.not_nil!
      parts = jwt.split('.')
      parts.size.should eq(3)

      header = JSON.parse(String.new(Base64.decode(parts[0])))
      header["alg"].as_s.should eq("RS256")
      header["typ"].as_s.should eq("JWT")
      header["kid"].as_s.should eq("key-id-42")

      claims = JSON.parse(String.new(Base64.decode(parts[1])))
      claims["iss"].as_s.should eq("querious@demo-project.iam.gserviceaccount.com")
      claims["aud"].as_s.should eq("http://127.0.0.1:#{addr.port}/token")
      claims["scope"].as_s.should eq(ObjectStore::GCSJwt::DEFAULT_SCOPE)

      signing_input = "#{parts[0]}.#{parts[1]}".to_slice
      sig_bytes = Base64.decode(parts[2])
      ObjectStore::GCSJwt.verify_rs256(TEST_RSA_PRIVATE_KEY_PEM, signing_input, sig_bytes).should be_true

      # Invalidate triggers a refresh
      provider.invalidate
      tok3 = provider.access_token
      tok3.access_token.should eq("sa-token-2")
      provider.refresh_count.should eq(2_i64)
    ensure
      oauth_server.close rescue nil
    end
  end

  it "fetches OAuth2 tokens from the GCE/GKE Metadata Server with Metadata-Flavor: Google" do
    seen_flavor : String? = nil
    seen_path : String? = nil

    meta_server = HTTP::Server.new do |ctx|
      seen_flavor = ctx.request.headers["Metadata-Flavor"]?
      seen_path = ctx.request.path
      if seen_flavor != "Google"
        ctx.response.status_code = 403
        ctx.response.print("Missing Metadata-Flavor header")
      else
        ctx.response.status_code = 200
        ctx.response.content_type = "application/json"
        ctx.response.print(%({"access_token":"gce-meta-token","token_type":"Bearer","expires_in":1800}))
      end
    end
    addr = meta_server.bind_tcp("127.0.0.1", 0)
    spawn { meta_server.listen }

    begin
      provider = ObjectStore::MetadataServerGCSCredentialsProvider.new(
        endpoint: "http://127.0.0.1:#{addr.port}",
      )
      tok = provider.access_token
      tok.access_token.should eq("gce-meta-token")
      seen_flavor.should eq("Google")
      seen_path.should eq("/computeMetadata/v1/instance/service-accounts/default/token")
    ensure
      meta_server.close rescue nil
    end
  end

  it "constructs a prefix-scoped store via GCSObjectStore.from_uri" do
    server = MockGCSServer.new
    store = ObjectStore::GCSObjectStore.from_uri(
      "gs://my-bucket/tenant-a/warehouse/",
      endpoint: server.endpoint,
      credentials_provider: ObjectStore::AnonymousGCSCredentialsProvider.new,
    )

    begin
      store.bucket.should eq("my-bucket")
      store.prefix.should eq("tenant-a/warehouse")

      store.put("table/part-0.parquet", "abc".to_slice)
      String.new(store.get("table/part-0.parquet")).should eq("abc")
      store.list.should eq(["table/part-0.parquet"])

      delim = store.list_with_delimiter
      delim.common_prefixes.should eq(["table/"])

      expect_raises(ArgumentError) do
        ObjectStore::GCSObjectStore.from_uri("s3://wrong-scheme/prefix")
      end
    ensure
      store.close
      server.close
    end
  end

  it "resolves credentials through GCSCredentialsProviderChain in priority order" do
    # Explicit chain falls through failing provider to static provider
    failing_meta = ObjectStore::MetadataServerGCSCredentialsProvider.new(
      endpoint: "http://127.0.0.1:1",
      timeout: 50.milliseconds,
    )
    static_prov = ObjectStore::StaticGCSCredentialsProvider.new("chain-fallback-token")
    chain = ObjectStore::GCSCredentialsProviderChain.new([
      failing_meta.as(ObjectStore::GCSCredentialsProvider),
      static_prov.as(ObjectStore::GCSCredentialsProvider),
    ])
    chain.access_token.access_token.should eq("chain-fallback-token")

    # Default chain respects GCS_EMULATOR_HOST with AnonymousGCSCredentialsProvider
    prev_tok = ENV["GCS_ACCESS_TOKEN"]?
    prev_creds = ENV["GOOGLE_APPLICATION_CREDENTIALS"]?
    begin
      ENV.delete("GCS_ACCESS_TOKEN")
      ENV.delete("GOOGLE_APPLICATION_CREDENTIALS")
      emu_chain = ObjectStore::GCSCredentialsProviderChain.default(emulator_host: "http://127.0.0.1:4443")
      emu_chain.authorization_header.should be_nil
    ensure
      prev_tok ? (ENV["GCS_ACCESS_TOKEN"] = prev_tok) : ENV.delete("GCS_ACCESS_TOKEN")
      prev_creds ? (ENV["GOOGLE_APPLICATION_CREDENTIALS"] = prev_creds) : ENV.delete("GOOGLE_APPLICATION_CREDENTIALS")
    end
  end

  it "parses GCS list JSON edge cases (escapes, numeric sizes, nested objects, timestamps, nulls)" do
    json = <<-JSON
      {
        "kind": "storage#objects",
        "nextPageToken": "tok-123",
        "extra": {"nested": [true, false, null, -42.5e2, "ignored \\"quote\\""]},
        "prefixes": ["pfx/dir\\/a/", "pfx/dir\\u002fb/"],
        "items": [
          {
            "kind": "storage#object",
            "name": "pfx/path\\/with \\"quotes\\" & \\u0041\\uD83D\\uDE00.parquet",
            "size": "123456",
            "etag": "CKj8/abc=",
            "generation": "1700000000000001",
            "updated": "2024-02-29T12:34:56.789Z",
            "metadata": {"k": "v", "arr": [1, 2, 3]}
          },
          {
            "name": "pfx/numeric.bin",
            "size": 9876,
            "etag": null,
            "generation": 42,
            "updated": "2026-12-19T08:00:00+02:00"
          },
          {
            "name": "pfx/bad_ts.bin",
            "size": null,
            "updated": "not-a-timestamp"
          }
        ]
      }
      JSON

    page = ObjectStore::GCSObjectStore.parse_list_json(json, strip_prefix: "pfx/")
    page.next_page_token.should eq("tok-123")
    page.prefixes.should eq(["dir/a/", "dir/b/"])
    page.items.size.should eq(3)

    page.items[0].path.should eq("path/with \"quotes\" & A\u{1F600}.parquet")
    page.items[0].size.should eq(123456_i64)
    page.items[0].e_tag.should eq("CKj8/abc=")
    page.items[0].version.should eq("1700000000000001")
    page.items[0].last_modified.should eq(Time.utc(2024, 2, 29, 12, 34, 56, nanosecond: 789_000_000))

    page.items[1].path.should eq("numeric.bin")
    page.items[1].size.should eq(9876_i64)
    page.items[1].e_tag.should be_nil
    page.items[1].version.should eq("42")
    page.items[1].last_modified.not_nil!.to_utc.should eq(Time.utc(2026, 12, 19, 6, 0, 0))

    page.items[2].path.should eq("bad_ts.bin")
    page.items[2].size.should eq(0_i64)
    page.items[2].last_modified.should be_nil

    empty_page = ObjectStore::GCSObjectStore.parse_list_json(%({"kind":"storage#objects","items":null,"prefixes":null,"nextPageToken":null}))
    empty_page.items.should be_empty
    empty_page.prefixes.should be_empty
    empty_page.next_page_token.should be_nil
  end

  it "parses compact and pretty GCS JSON with arbitrary field order, UTF-8, escaped keys, timeCreated fallback, nested ignored fields, and malformed errors" do
    # 1. Compact JSON with arbitrary key order, raw multibyte UTF-8, identical & distinct timestamps,
    #    timeCreated fallback, nested customerEncryption/metadata with braces & escaped quotes
    compact = %({"items":[{"updated":"2026-12-19T06:00:00.123456Z","customerEncryption":{"encryptionAlgorithm":"AES256","note":"{not [a] real \\"end\\"}"},"size":"4096","generation":"1001","etag":"E1","name":"pfx/日本語/part-0.parquet"},{"timeCreated":"2026-12-19T06:00:00.123456Z","name":"pfx/emoji-🚀.parquet","size":"0","etag":"E2","generation":"1002"},{"updated":"2026-12-19T07:30:15Z","timeCreated":"2025-01-01T00:00:00Z","name":"pfx/both-ts.parquet","size":"9999999999","etag":"E3","generation":"1003"},{"updated":"2026-12-19T08:00:00-05:30","name":"pfx/tz-offset.parquet","size":"1"}],"prefixes":["pfx/sub-1/","pfx/日本語/"],"nextPageToken":""})

    page = ObjectStore::GCSObjectStore.parse_list_json(compact, strip_prefix: "pfx/")
    page.next_page_token.should be_nil # empty string normalized to nil
    page.prefixes.should eq(["sub-1/", "日本語/"])
    page.prefixes[1].size.should eq(4) # UTF-8 char count exact!
    page.items.size.should eq(4)

    # Item 0: raw multibyte UTF-8 (verify both bytesize and char count)
    page.items[0].path.should eq("日本語/part-0.parquet")
    page.items[0].path.size.should eq(18)
    page.items[0].size.should eq(4096_i64)
    page.items[0].e_tag.should eq("E1")
    page.items[0].version.should eq("1001")
    page.items[0].last_modified.should eq(Time.utc(2026, 12, 19, 6, 0, 0, nanosecond: 123_456_000))

    # Item 1: timeCreated fallback when updated is omitted + cache hit on identical timestamp
    page.items[1].path.should eq("emoji-🚀.parquet")
    page.items[1].path.size.should eq(15)
    page.items[1].size.should eq(0_i64)
    page.items[1].last_modified.should eq(Time.utc(2026, 12, 19, 6, 0, 0, nanosecond: 123_456_000))

    # Item 2: updated takes precedence over timeCreated + cache miss on distinct timestamp
    page.items[2].path.should eq("both-ts.parquet")
    page.items[2].size.should eq(9_999_999_999_i64)
    page.items[2].last_modified.should eq(Time.utc(2026, 12, 19, 7, 30, 15))

    # Item 3: negative timezone offset fallback to Time.parse_rfc3339
    page.items[3].path.should eq("tz-offset.parquet")
    page.items[3].size.should eq(1_i64)
    page.items[3].last_modified.not_nil!.to_utc.should eq(Time.utc(2026, 12, 19, 13, 30, 0))

    # 2. Pretty-printed JSON with whitespace around ':' and escaped keys
    pretty = <<-JSON
      {
        "it\\u0065ms" : [
          {
            "na\\u006de" : "dir/line1\\nline2\\t\\"q\\"\\\\end",
            "si\\u007ae" : "512",
            "et\\u0061g" : "W/\\"abc\\"",
            "gen\\u0065ration" : "77",
            "upd\\u0061ted" : "2026-12-19T06:00:00.5Z"
          },
          {}
        ],
        "nextPageToken" : "next-tok-2"
      }
      JSON

    p2 = ObjectStore::GCSObjectStore.parse_list_json(pretty)
    p2.next_page_token.should eq("next-tok-2")
    p2.items.size.should eq(2)
    p2.items[0].path.should eq("dir/line1\nline2\t\"q\"\\end")
    p2.items[0].size.should eq(512_i64)
    p2.items[0].e_tag.should eq("W/\"abc\"")
    p2.items[0].version.should eq("77")
    p2.items[0].last_modified.should eq(Time.utc(2026, 12, 19, 6, 0, 0, nanosecond: 500_000_000))
    p2.items[1].path.should eq("")
    p2.items[1].size.should eq(0_i64)

    # 3. Empty object and empty items array
    p3 = ObjectStore::GCSObjectStore.parse_list_json("{}")
    p3.items.should be_empty
    p3.prefixes.should be_empty
    p3.next_page_token.should be_nil

    p4 = ObjectStore::GCSObjectStore.parse_list_json(%({"items":[],"prefixes":[]}))
    p4.items.should be_empty
    p4.prefixes.should be_empty

    # 4. Malformed JSON raises JSON::ParseException
    expect_raises(JSON::ParseException) { ObjectStore::GCSObjectStore.parse_list_json(%q({"items":[{"name":"unterminated})) }
    expect_raises(JSON::ParseException) { ObjectStore::GCSObjectStore.parse_list_json(%([1, 2, 3])) }
    expect_raises(JSON::ParseException) { ObjectStore::GCSObjectStore.parse_list_json(%q({"items":[{"name":"bad\uD800"}]})) }
    expect_raises(JSON::ParseException) { ObjectStore::GCSObjectStore.parse_list_json(%q({"items":[{"name":"bad\uDC00"}]})) }

    # 5. Compact JSON with key starting with unicode escape (e.g. "\u006eame")
    esc_key_page = ObjectStore::GCSObjectStore.parse_list_json(%q({"items":[{"\u006eame":"escaped-key.txt","size":"7"}]}))
    esc_key_page.items.size.should eq(1)
    esc_key_page.items[0].path.should eq("escaped-key.txt")
    esc_key_page.items[0].size.should eq(7_i64)
  end

  it "does not lose data on rename with leading slash (rename('a/b', '/a/b'))" do
    server = MockGCSServer.new
    store = ObjectStore::GCSObjectStore.new(
      bucket: "rename-bucket",
      endpoint: server.endpoint,
      credentials_provider: ObjectStore::AnonymousGCSCredentialsProvider.new,
    )

    begin
      store.put("a/b", "precious-data".to_slice)
      store.rename("a/b", "/a/b")
      store.exists?("a/b").should be_true
      String.new(store.get("a/b")).should eq("precious-data")
    ensure
      store.close
      server.close
    end
  end

  it "handles 308 partial Range commits in resumable uploads by uploading the remaining tail" do
    server = MockGCSServer.new
    server.partial_resumable_max_bytes = 12
    store = ObjectStore::GCSObjectStore.new(
      bucket: "partial-range-bucket",
      endpoint: server.endpoint,
      credentials_provider: ObjectStore::AnonymousGCSCredentialsProvider.new,
      multipart_threshold: 32_i64,
      multipart_chunk_size: 32_i64,
    )

    begin
      payload = Bytes.new(80) { |i| ((i * 7 + 3) & 0xff).to_u8 }
      store.put_multipart("multi/partial.bin") do |up|
        up.put_part(payload)
      end
      store.get("multi/partial.bin").should eq(payload)
    ensure
      store.close
      server.close
    end
  end

  it "raises IO::Error on put_part after complete without sending DELETE abort" do
    server = MockGCSServer.new
    store = ObjectStore::GCSObjectStore.new(
      bucket: "lifecycle-bucket",
      endpoint: server.endpoint,
      credentials_provider: ObjectStore::AnonymousGCSCredentialsProvider.new,
      multipart_chunk_size: 32_i64,
    )

    begin
      up = store.put_multipart("multi/completed.bin").as(ObjectStore::GCSResumableUpload)
      up.put_part(Bytes.new(64, 0x55_u8))
      up.complete
      up.chunks_uploaded.should eq(2) # exact multiple: no extra empty-body PUT

      expect_raises(IO::Error, /already closed/) do
        up.put_part("late".to_slice)
      end
      server.aborted_sessions.should be_empty
      store.get("multi/completed.bin").should eq(Bytes.new(64, 0x55_u8))
    ensure
      store.close
      server.close
    end
  end

  it "reuses keep-alive connections on 404 NotFoundError responses" do
    server = MockGCSServer.new
    store = ObjectStore::GCSObjectStore.new(
      bucket: "keepalive-404-bucket",
      endpoint: server.endpoint,
      credentials_provider: ObjectStore::AnonymousGCSCredentialsProvider.new,
    )

    begin
      store.put("seed.txt", "ok".to_slice)
      created_after_seed = store.connection_pool.created_count

      expect_raises(ObjectStore::NotFoundError) { store.get("missing-1.txt") }
      expect_raises(ObjectStore::NotFoundError) { store.head("missing-2.txt") }
      expect_raises(ObjectStore::NotFoundError) { store.get("missing-3.txt") }

      store.connection_pool.created_count.should eq(created_after_seed)
      String.new(store.get("seed.txt")).should eq("ok")
      store.connection_pool.created_count.should eq(created_after_seed)
    ensure
      store.close
      server.close
    end
  end

  it "invalidates credentials and retries once on HTTP 401" do
    server = MockGCSServer.new(expected_auth: "Bearer fresh-token")
    tokens = ["stale-token", "fresh-token"]
    provider = ObjectStore::RotatingTestCredentialsProvider.new(tokens)
    store = ObjectStore::GCSObjectStore.new(
      bucket: "auth-401-bucket",
      endpoint: server.endpoint,
      credentials_provider: provider,
    )

    begin
      store.put("secret.txt", "classified".to_slice)
      String.new(store.get("secret.txt")).should eq("classified")
      provider.refresh_count.should eq(2_i64)
      server.last_auth_header.should eq("Bearer fresh-token")
    ensure
      store.close
      server.close
    end
  end

  it "raises IO::Error when checking out from a closed GCSConnectionPool" do
    pool = ObjectStore::GCSConnectionPool.new(host: "127.0.0.1", port: 80)
    pool.close
    expect_raises(IO::Error, /closed/) do
      pool.checkout
    end
  end
end

class ObjectStore::RotatingTestCredentialsProvider < ObjectStore::RefreshingGCSCredentialsProvider
  def initialize(@tokens : Array(String))
    super(refresh_buffer: 1.minute)
    @idx = Atomic(Int32).new(0)
  end

  protected def fetch_token : ObjectStore::GCSAccessToken
    i = @idx.add(1)
    tok = @tokens[Math.min(i, @tokens.size - 1)]
    ObjectStore::GCSAccessToken.new(tok, "Bearer", Time.utc + 1.hour)
  end
end
