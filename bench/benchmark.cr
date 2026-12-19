require "json"
require "../src/object-store-gcs"

struct BenchResult
  include JSON::Serializable

  getter name : String
  getter iterations : Int32
  getter min_ms : Float64
  getter median_ms : Float64
  getter p95_ms : Float64
  getter ops_per_sec : Float64
  getter items_per_sec : Float64
  getter unit : String

  def initialize(
    @name : String,
    @iterations : Int32,
    @min_ms : Float64,
    @median_ms : Float64,
    @p95_ms : Float64,
    @ops_per_sec : Float64,
    @items_per_sec : Float64,
    @unit : String,
  )
  end
end

struct BenchReport
  include JSON::Serializable

  getter shard : String
  getter benchmarks : Array(BenchResult)

  def initialize(@shard : String, @benchmarks : Array(BenchResult))
  end
end

def run_bench(
  name : String,
  items_per_iter : Int64,
  unit : String,
  warmup : Int32 = 2,
  iterations : Int32 = 10,
  &
) : BenchResult
  warmup.times { yield }

  samples = Array(Float64).new(iterations)
  iterations.times do
    t0 = Time.instant
    yield
    samples << (Time.instant - t0).total_milliseconds
  end

  samples.sort!
  min_ms = samples.first
  median_ms = if samples.size.odd?
                samples[samples.size // 2]
              else
                (samples[samples.size // 2 - 1] + samples[samples.size // 2]) / 2.0
              end
  p95_idx = Math.min(samples.size - 1, ((samples.size - 1) * 0.95).ceil.to_i)
  p95_ms = samples[p95_idx]

  safe_median = median_ms > 0.0 ? median_ms : 1e-6
  ops_per_sec = 1000.0 / safe_median
  items_per_sec = items_per_iter.to_f64 * ops_per_sec

  BenchResult.new(
    name: name,
    iterations: iterations,
    min_ms: min_ms.round(3),
    median_ms: median_ms.round(3),
    p95_ms: p95_ms.round(3),
    ops_per_sec: ops_per_sec.round(1),
    items_per_sec: items_per_sec.round(1),
    unit: unit,
  )
end

def emit_report(report : BenchReport, json_mode : Bool) : Nil
  if json_mode
    puts report.to_json
  else
    puts "Benchmark Report: #{report.shard}"
    puts sprintf("%-36s %6s %10s %10s %10s %12s %16s %s",
      "Name", "Iters", "Min(ms)", "Med(ms)", "P95(ms)", "Ops/s", "Throughput", "Unit")
    puts "-" * 116
    report.benchmarks.each do |b|
      puts sprintf("%-36s %6d %10.3f %10.3f %10.3f %12.1f %16.1f %s",
        b.name, b.iterations, b.min_ms, b.median_ms, b.p95_ms, b.ops_per_sec, b.items_per_sec, b.unit)
    end
  end
end

BENCH_RSA_KEY = <<-PEM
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

json_mode = ARGV.includes?("--json")
results = [] of BenchResult
sink = 0_i64

# --- 1. jwt_rs256_sign_100_assertions ---
begin
  results << run_bench("jwt_rs256_sign_100_assertions", 100_i64, "sigs/s", warmup: 1, iterations: 5) do
    acc = 0_i64
    now = Time.utc
    100.times do
      jwt = ObjectStore::GCSJwt.build_service_account_assertion(
        client_email: "querious-bench@project.iam.gserviceaccount.com",
        private_key_pem: BENCH_RSA_KEY,
        token_uri: ObjectStore::ServiceAccountGCSCredentialsProvider::DEFAULT_TOKEN_URI,
        now: now,
      )
      acc += jwt.bytesize.to_i64
    end
    sink &+= acc
  end
end

# --- 2. json_list_parse_1k_objects ---
begin
  prefix = "warehouse/events/year=2026/month=12/"
  json_body = JSON.build do |json|
    json.object do
      json.field "kind", "storage#objects"
      json.field "nextPageToken", "Cgt3YXJlaG91c2UvZXZlbnRzL3BhcnQtOTk5"
      json.field "items" do
        json.array do
          1_000.times do |i|
            day = (i % 28) + 1
            key = sprintf("%sday=%02d/node-%02d/part-%08d.vortex", prefix, day, i % 16, i)
            json.object do
              json.field "kind", "storage#object"
              json.field "name", key
              json.field "size", (65_536 + i * 1024).to_s
              json.field "etag", "CKqR4N/D7oUDEAE="
              json.field "generation", (1_700_000_000_000_i64 + i).to_s
              json.field "updated", "2026-12-18T06:15:00.000Z"
            end
          end
        end
      end
    end
  end

  results << run_bench("json_list_parse_1k_objects", 1_000_i64, "keys/s", warmup: 2, iterations: 15) do
    page = ObjectStore::GCSObjectStore.parse_list_json(json_body)
    raise "Expected 1000 items, got #{page.items.size}" unless page.items.size == 1_000 && page.next_page_token
    sink &+= page.items.size.to_i64 + page.next_page_token.not_nil!.bytesize.to_i64
  end
end

raise "Unexpected sink" if sink == -1_i64
emit_report(BenchReport.new("object-store-gcs", results), json_mode)
