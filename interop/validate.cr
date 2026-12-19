# Standalone live fake-gcs-server interoperability validation suite for `object-store-gcs`.
#
# Run from `shards/object-store-gcs`:
#   crystal run -Dexecution_context interop/validate.cr
#
# Optional environment overrides:
#   CONTAINER_CLI - force `docker` or `container` (auto-detected by default)
#   GCS_IMAGE     - container image (default: fsouza/fake-gcs-server:latest)

require "digest/sha256"
require "http/client"
require "socket"
require "uri"
require "../src/object-store-gcs"

GCS_IMAGE = ENV["GCS_IMAGE"]? || "fsouza/fake-gcs-server:latest"

class ValidationRunner
  getter passed = 0
  getter failed = 0
  getter failures = [] of String

  def section(name : String, &) : Nil
    print "  [RUN ] #{name} ... "
    STDOUT.flush
    t0 = Time.instant
    begin
      yield
      elapsed_ms = (Time.instant - t0).total_milliseconds.round(1)
      @passed += 1
      puts "PASS (#{elapsed_ms}ms)"
    rescue ex
      elapsed_ms = (Time.instant - t0).total_milliseconds.round(1)
      @failed += 1
      msg = "#{name}: #{ex.class}: #{ex.message}"
      @failures << msg
      puts "FAIL (#{elapsed_ms}ms)"
      puts "         #{ex.class}: #{ex.message}"
      if bt = ex.backtrace?
        bt.first(6).each { |line| puts "           #{line}" }
      end
    end
    STDOUT.flush
  end

  def assert(cond : Bool, msg : String) : Nil
    raise "Assertion failed: #{msg}" unless cond
  end

  def assert_eq(actual, expected, msg : String = "") : Nil
    unless actual == expected
      prefix = msg.empty? ? "" : "#{msg}: "
      raise "Assertion failed: #{prefix}expected #{expected.inspect}, got #{actual.inspect}"
    end
  end
end

def run_cmd(cmd : String, args : Array(String)) : {Int32, String, String}
  out_io = IO::Memory.new
  err_io = IO::Memory.new
  status = Process.run(cmd, args, output: out_io, error: err_io)
  {status.exit_code, out_io.to_s, err_io.to_s}
end

def detect_container_cli : String
  if env_cli = ENV["CONTAINER_CLI"]?
    cli = env_cli.strip
    return cli unless cli.empty?
  end
  if Process.find_executable("docker")
    code, _, _ = run_cmd("docker", ["info"])
    return "docker" if code == 0
  end
  if Process.find_executable("container")
    code, _, _ = run_cmd("container", ["ls"])
    return "container" if code == 0
  end
  raise "No container CLI found (tried `docker` and `container`; set CONTAINER_CLI to override)"
end

def find_free_port : Int32
  server = TCPServer.new("127.0.0.1", 0)
  port = server.local_address.port
  server.close
  port
end

def wait_for_http_ok(url : String, timeout : Time::Span = 30.seconds) : Nil
  deadline = Time.instant + timeout
  last_err = "no response"
  uri = URI.parse(url)
  host = uri.host.not_nil!
  port = uri.port || (uri.scheme == "https" ? 443 : 80)
  path = uri.request_target

  while Time.instant < deadline
    client = HTTP::Client.new(host, port: port, tls: uri.scheme == "https")
    client.connect_timeout = 1.second
    client.read_timeout = 2.seconds
    begin
      resp = client.get(path)
      return if resp.status_code >= 200 && resp.status_code < 300
      last_err = "HTTP #{resp.status_code}: #{resp.body}"
    rescue ex
      last_err = "#{ex.class}: #{ex.message}"
    ensure
      client.close rescue nil
    end
    sleep(200.milliseconds)
  end
  raise "Timed out waiting for #{url} (last error: #{last_err})"
end

def sha256_hex(bytes : Bytes) : String
  Digest::SHA256.hexdigest(bytes)
end

def deterministic_bytes(size : Int32, seed : UInt64 = 0x9E3779B97F4A7C15_u64) : Bytes
  buf = Bytes.new(size)
  x = seed
  i = 0
  while i < size
    x ^= x >> 12
    x ^= x << 25
    x ^= x >> 27
    v = x &* 0x2545F4914F6CDD1D_u64
    8.times do |b|
      break if i >= size
      buf[i] = ((v >> (b * 8)) & 0xFF_u64).to_u8
      i += 1
    end
  end
  buf
end

cli = detect_container_cli
port = find_free_port
endpoint = "http://127.0.0.1:#{port}"
bucket = "querious-gcs-interop"
container_name = "querious-gcs-interop-#{Process.pid}-#{Random.rand(100_000)}"

puts "=== object-store-gcs Live fake-gcs-server Interop Validation ==="
puts "Container CLI : #{cli}"
puts "Image         : #{GCS_IMAGE}"
puts "Endpoint      : #{endpoint}  Bucket: #{bucket}"
STDOUT.flush

run_cmd(cli, ["rm", "-f", container_name])
code, out_s, err_s = run_cmd(
  cli,
  [
    "run", "-d", "--rm",
    "--name", container_name,
    "-p", "127.0.0.1:#{port}:4443",
    GCS_IMAGE,
    "-scheme", "http",
    "-port", "4443",
    "-external-url", endpoint,
  ],
)
unless code == 0
  STDERR.puts "Failed to start fake-gcs-server container via `#{cli}` (exit=#{code}): #{err_s} #{out_s}"
  exit 1
end

runner = ValidationRunner.new
store : ObjectStore::GCSObjectStore? = nil

begin
  wait_for_http_ok("#{endpoint}/storage/v1/b", timeout: 30.seconds)

  # Create bucket via POST /storage/v1/b
  http = HTTP::Client.new("127.0.0.1", port: port)
  begin
    resp = http.post(
      "/storage/v1/b",
      headers: HTTP::Headers{"Content-Type" => "application/json"},
      body: %({"name":"#{bucket}"}),
    )
    unless resp.success? || resp.status_code == 409
      raise "Create GCS bucket failed (#{resp.status_code}): #{resp.body}"
    end
  ensure
    http.close
  end

  gcs = ObjectStore::GCSObjectStore.new(
    bucket: bucket,
    endpoint: endpoint,
    credentials_provider: ObjectStore::AnonymousGCSCredentialsProvider.new,
    multipart_threshold: 256_i64 * 1024,
    multipart_chunk_size: 256_i64 * 1024,
    range_chunk_size: 16 * 1024,
    range_max_cached_chunks: 4,
  )
  store = gcs

  k1 = "alpha/hello.bin"
  payload1 = "querious-gcs-interop-\x00\xFF\x01\x02".to_slice

  # 1. Basic PUT / GET / HEAD / exists? / get_if_exists
  runner.section("1. PUT / GET / HEAD / exists? / get_if_exists") do
    missing = "alpha/does-not-exist.bin"
    runner.assert(!gcs.exists?(k1), "key should not exist initially")
    runner.assert_eq(gcs.get_if_exists(missing), nil, "get_if_exists miss")

    got_not_found = false
    begin
      gcs.get(missing)
    rescue ObjectStore::NotFoundError
      got_not_found = true
    end
    runner.assert(got_not_found, "get on missing key should raise NotFoundError")

    gcs.put(k1, payload1)
    runner.assert(gcs.exists?(k1), "key exists after put")
    runner.assert_eq(gcs.get(k1), payload1, "get exact bytes")
    runner.assert_eq(gcs.get_if_exists(k1), payload1, "get_if_exists hit")
    meta = gcs.head(k1)
    runner.assert_eq(meta.size, payload1.size.to_i64, "head size")
    runner.assert_eq(gcs.head_size(k1), payload1.size.to_i64, "head_size")
  end

  # 2. get_range & RangeReadIO (128 KiB SHA-256)
  rk = "range/blob-128k.bin"
  runner.section("2. get_range & RangeReadIO (128 KiB binary object & SHA-256)") do
    rsize = 128 * 1024
    rpayload = deterministic_bytes(rsize, 0x1122334455667788_u64)
    rsha = sha256_hex(rpayload)
    gcs.put(rk, rpayload)

    runner.assert_eq(gcs.get_range(rk, 0_i64, 0_i64), Bytes.empty, "zero length range")
    runner.assert_eq(gcs.get_range(rk, 0_i64, 33_i64), rpayload[0, 33], "head range")
    runner.assert_eq(gcs.get_range(rk, 40_000_i64, 12_345_i64), rpayload[40_000, 12_345], "middle range")
    runner.assert_eq(gcs.get_range(rk, (rsize - 4096).to_i64, 4096_i64), rpayload[rsize - 4096, 4096], "tail range")
    runner.assert_eq(gcs.get_range(rk, (rsize + 50).to_i64, 64_i64), Bytes.empty, "past-EOF 416 range")

    gcs.open_read(rk) do |io|
      rio = io.as(ObjectStore::RangeReadIO)
      runner.assert_eq(rio.size, rsize.to_i64, "RangeReadIO size")

      rio.seek(-256, IO::Seek::End)
      tail = Bytes.new(256)
      rio.read_fully(tail)
      runner.assert_eq(tail, rpayload[rsize - 256, 256], "RangeReadIO tail seek")

      rio.seek(33_333, IO::Seek::Set)
      mid = Bytes.new(5_000)
      rio.read_fully(mid)
      runner.assert_eq(mid, rpayload[33_333, 5_000], "RangeReadIO mid seek")

      rio.seek(-5_000, IO::Seek::Current)
      mid2 = Bytes.new(5_000)
      rio.read_fully(mid2)
      runner.assert_eq(mid2, mid, "RangeReadIO current seek cached")
      runner.assert(rio.cache_hit_count > 0, "RangeReadIO LRU cache hit > 0")

      rio.rewind
      full = IO::Memory.new(rsize)
      buf = Bytes.new(4096)
      while (n = rio.read(buf)) > 0
        full.write(buf[0, n])
      end
      runner.assert_eq(sha256_hex(full.to_slice), rsha, "RangeReadIO full stream SHA-256")
    end
  end

  # 3. Paginated list & list_with_delimiter
  list_keys = [
    "tree/root1.txt",
    "tree/root2.txt",
    "tree/subA/a1.txt",
    "tree/subA/a2.txt",
    "tree/subB/b1.txt",
  ]
  runner.section("3. Paginated list (max_results=2) & list_with_delimiter") do
    list_keys.each { |k| gcs.put(k, k.to_slice) }

    all_listed = gcs.list("tree/", max_results: 2)
    runner.assert_eq(all_listed, list_keys.sort, "paginated list max_results=2")

    delim = gcs.list_with_delimiter("tree/")
    runner.assert_eq(delim.objects.map(&.path), ["tree/root1.txt", "tree/root2.txt"], "list_with_delimiter objects")
    runner.assert_eq(delim.common_prefixes, ["tree/subA/", "tree/subB/"], "list_with_delimiter common_prefixes")
  end

  # 4. put_opts(PutMode::Create) -> PreconditionFailedError
  cas_key = "cas/create-once.json"
  runner.section("4. put_opts(PutMode::Create) -> 412 PreconditionFailedError") do
    v1 = %({"v":1}).to_slice
    v2 = %({"v":2}).to_slice
    m_created = gcs.put_opts(cas_key, v1, ObjectStore::PutMode::Create)
    runner.assert_eq(m_created.size, v1.size.to_i64, "put_opts Create size")

    got_precond = false
    begin
      gcs.put_opts(cas_key, v2, ObjectStore::PutMode::Create)
    rescue ObjectStore::PreconditionFailedError
      got_precond = true
    end
    runner.assert(got_precond, "duplicate put_opts(PutMode::Create) must raise PreconditionFailedError")
    runner.assert_eq(gcs.get(cas_key), v1, "original payload preserved after 412")
    runner.assert_eq(gcs.put_if_absent(cas_key, v2), false, "put_if_absent returns false on existing key")
  end

  # 5. Resumable multipart upload (put_multipart & open_write)
  mp_key = "multipart/explicit.bin"
  ow_key = "multipart/open-write.bin"
  runner.section("5. Resumable put_multipart & open_write (600 KiB SHA-256)") do
    mp_size = 600 * 1024
    mp_payload = deterministic_bytes(mp_size, 0xABCDEF0123456789_u64)
    mp_sha = sha256_hex(mp_payload)

    up = gcs.put_multipart(mp_key)
    up.put_part(mp_payload[0, 300 * 1024])
    up.put_part(mp_payload[300 * 1024, mp_size - 300 * 1024])
    up.complete
    runner.assert_eq(gcs.head_size(mp_key), mp_size.to_i64, "put_multipart size")
    runner.assert_eq(sha256_hex(gcs.get(mp_key)), mp_sha, "put_multipart SHA-256")

    gcs.open_write(ow_key) do |w|
      off = 0
      while off < mp_size
        chunk_len = Math.min(70_000, mp_size - off)
        w.write(mp_payload[off, chunk_len])
        off += chunk_len
      end
    end
    runner.assert_eq(gcs.head_size(ow_key), mp_size.to_i64, "open_write resumable size")
    runner.assert_eq(sha256_hex(gcs.get(ow_key)), mp_sha, "open_write resumable SHA-256")
  end

  # 6. copy, delete & delete_many
  runner.section("6. copy, delete & delete_many") do
    copy_dst = "copy/hello-copy.bin"
    gcs.copy(k1, copy_dst)
    runner.assert_eq(gcs.get(copy_dst), payload1, "copy exact bytes")

    gcs.delete(k1)
    runner.assert(!gcs.exists?(k1), "deleted key no longer exists")
    gcs.delete(k1) # idempotent 404

    deleted_n = gcs.delete_many(list_keys + [rk, cas_key, mp_key, ow_key, copy_dst])
    runner.assert_eq(deleted_n, list_keys.size + 5, "delete_many count")
    runner.assert_eq(gcs.list(""), [] of String, "bucket empty after cleanup")
  end
ensure
  store.try(&.close)
  run_cmd(cli, ["rm", "-f", container_name])
end

puts "=== Summary: #{runner.passed} passed, #{runner.failed} failed ==="
unless runner.failures.empty?
  runner.failures.each { |f| puts "  FAIL: #{f}" }
end
exit(runner.failed == 0 ? 0 : 1)
