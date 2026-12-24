require "http/client"
require "json"
require "openssl"
require "sync"
require "uri"
require "object-store"
require "./jwt"

module ObjectStore
  # Immutable OAuth2 access token snapshot with optional expiration.
  #
  # ```
  # token = ObjectStore::GCSAccessToken.new(
  #   access_token: "ya29.example-token",
  #   expires_at: Time.utc + 1.hour,
  # )
  # token.authorization_header # => "Bearer ya29.example-token"
  # token.expired?             # => false
  # ```
  struct GCSAccessToken
    # Raw OAuth2 access token string (empty for anonymous tokens).
    getter access_token : String

    # OAuth2 token scheme prefix (typically `"Bearer"`).
    getter token_type : String

    # Optional UTC expiration timestamp, or `nil` if the token does not expire.
    getter expires_at : Time?

    # Creates a new `GCSAccessToken` snapshot.
    def initialize(
      @access_token : String,
      @token_type : String = "Bearer",
      @expires_at : Time? = nil,
    )
    end

    # Returns `true` if the token has an expiration timestamp and is within
    # `buffer` of expiring (or already expired) relative to `now`.
    def expired?(buffer : Time::Span = 60.seconds, now : Time = Time.utc) : Bool
      if exp = @expires_at
        now + buffer >= exp
      else
        false
      end
    end

    # Returns `"<token_type> <access_token>"` suitable for an HTTP
    # `Authorization` header, or `nil` for anonymous tokens.
    def authorization_header : String?
      return nil if @access_token.empty?
      "#{@token_type} #{@access_token}"
    end
  end

  # Interface for pluggable GCS OAuth2 credential providers.
  #
  # Built-in implementations include `ServiceAccountGCSCredentialsProvider`,
  # `MetadataServerGCSCredentialsProvider`, `StaticGCSCredentialsProvider`,
  # `AnonymousGCSCredentialsProvider`, and `GCSCredentialsProviderChain`.
  #
  # ```
  # class EnvTokenProvider
  #   include ObjectStore::GCSCredentialsProvider
  #
  #   def access_token : ObjectStore::GCSAccessToken
  #     ObjectStore::GCSAccessToken.new(ENV["MY_GCS_TOKEN"])
  #   end
  # end
  # ```
  module GCSCredentialsProvider
    # Returns a valid `GCSAccessToken`, refreshing it if necessary.
    abstract def access_token : GCSAccessToken

    # Returns the formatted HTTP `Authorization` header value, or `nil` for
    # unauthenticated requests.
    def authorization_header : String?
      access_token.authorization_header
    end

    # Clears any cached token so the next `access_token` call fetches fresh
    # credentials. Called automatically by `GCSObjectStore` after a `401`
    # response.
    def invalidate : Nil
    end
  end

  # Static OAuth2 Bearer token provider with optional expiry.
  #
  # ```
  # creds = ObjectStore::StaticGCSCredentialsProvider.new(
  #   access_token: "ya29.example-token",
  #   expires_at: Time.utc + 1.hour,
  # )
  # store = ObjectStore::GCS.new(bucket: "my-bucket", credentials_provider: creds)
  # ```
  class StaticGCSCredentialsProvider
    include GCSCredentialsProvider

    # Creates a static provider from a raw `access_token`, optional
    # `expires_at`, and `token_type` (default `"Bearer"`).
    def initialize(
      access_token : String,
      expires_at : Time? = nil,
      token_type : String = "Bearer",
    )
      @token = GCSAccessToken.new(
        access_token: access_token,
        token_type: token_type,
        expires_at: expires_at,
      )
    end

    # Creates a static provider wrapping an existing `GCSAccessToken`.
    def initialize(@token : GCSAccessToken)
    end

    # Returns the fixed `GCSAccessToken`.
    def access_token : GCSAccessToken
      @token
    end
  end

  # Anonymous credential provider that omits the `Authorization` header.
  #
  # Suitable for public GCS buckets and local emulators such as
  # `fake-gcs-server`.
  #
  # ```
  # store = ObjectStore::GCS.new(
  #   bucket: "public-dataset",
  #   credentials_provider: ObjectStore::AnonymousGCSCredentialsProvider.new,
  # )
  # ```
  class AnonymousGCSCredentialsProvider
    include GCSCredentialsProvider

    # Shared empty token instance returned by `#access_token`.
    EMPTY_TOKEN = GCSAccessToken.new("", "")

    # Returns `EMPTY_TOKEN`.
    def access_token : GCSAccessToken
      EMPTY_TOKEN
    end

    # Always returns `nil` so no `Authorization` header is sent.
    def authorization_header : String?
      nil
    end
  end

  # Thread-safe caching base class that proactively refreshes OAuth2 tokens
  # before they expire using single-flight concurrency control.
  #
  # Subclasses implement `#fetch_token` to obtain a fresh `GCSAccessToken`.
  # When a cached token enters the `refresh_buffer` window (but is not yet
  # hard-expired), a single fiber performs the refresh while concurrent callers
  # continue using the still-valid cached token without blocking on network I/O.
  #
  # ```
  # class CustomTokenProvider < ObjectStore::RefreshingGCSCredentialsProvider
  #   protected def fetch_token : ObjectStore::GCSAccessToken
  #     ObjectStore::GCSAccessToken.new("fresh-token", expires_at: Time.utc + 1.hour)
  #   end
  # end
  # ```
  abstract class RefreshingGCSCredentialsProvider
    include GCSCredentialsProvider

    # Lead time before token expiration at which proactive refresh begins.
    getter refresh_buffer : Time::Span

    @lock = Sync::RWLock.new
    @refresh_mutex = Sync::Mutex.new
    @refreshing = Atomic(Bool).new(false)
    @refresh_count = Atomic(Int64).new(0_i64)
    @cached : GCSAccessToken?

    # Creates a refreshing provider that starts refreshing tokens
    # `refresh_buffer` before expiration (default `5.minutes`).
    def initialize(@refresh_buffer : Time::Span = 5.minutes)
    end

    # Returns the total number of successful token fetches performed by this
    # provider.
    def refresh_count : Int64
      @refresh_count.get
    end

    # Returns the cached `GCSAccessToken`, transparently refreshing it when
    # absent, expired, or within `refresh_buffer` of expiring.
    def access_token : GCSAccessToken
      cached = @lock.read { @cached }
      if cached && !cached.expired?(buffer: @refresh_buffer)
        return cached
      end

      # If the cached token is still valid (only within proactive refresh_buffer),
      # perform single-flight refresh without holding @lock across network I/O and
      # let concurrent readers continue using the valid token.
      if cached && !cached.expired?(buffer: 0.seconds)
        if @refreshing.compare_and_set(false, true).last
          begin
            return refresh_single_flight
          ensure
            @refreshing.set(false)
          end
        else
          return cached
        end
      end

      # Token is missing or hard-expired: serialize on @refresh_mutex without
      # holding @lock across blocking network I/O.
      @refresh_mutex.synchronize do
        @refreshing.set(true)
        begin
          refresh_locked
        ensure
          @refreshing.set(false)
        end
      end
    end

    # Evicts the currently cached token so the next `#access_token` call forces
    # a refresh.
    def invalidate : Nil
      @lock.write { @cached = nil }
    end

    private def refresh_single_flight : GCSAccessToken
      @refresh_mutex.synchronize { refresh_locked }
    end

    private def refresh_locked : GCSAccessToken
      current = @lock.read { @cached }
      if current && !current.expired?(buffer: @refresh_buffer)
        return current
      end

      begin
        fresh = fetch_token
        @lock.write { @cached = fresh }
        @refresh_count.add(1_i64)
        fresh
      rescue ex
        if current && !current.expired?(buffer: 0.seconds)
          return current
        end
        raise ex
      end
    end

    # Fetches a new `GCSAccessToken` from the underlying token source.
    protected abstract def fetch_token : GCSAccessToken
  end

  # GCP Service Account JSON OAuth2 JWT Bearer credentials provider.
  #
  # Parses `client_email`, `private_key`, and `token_uri` from a GCP service
  # account JSON key file or string, creates an RS256-signed JWT assertion via
  # OpenSSL `EVP_PKEY` (`GCSJwt`), and exchanges it at `token_uri` using
  # `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer` with thread-safe
  # caching and proactive refresh.
  #
  # ```
  # # From a JSON key file on disk
  # creds = ObjectStore::ServiceAccountGCSCredentialsProvider.from_file("/etc/gcp/sa.json")
  #
  # # Or from an in-memory JSON string
  # creds = ObjectStore::ServiceAccountGCSCredentialsProvider.from_json(ENV["GCP_SA_JSON"])
  #
  # store = ObjectStore::GCS.new(bucket: "analytics-lake", credentials_provider: creds)
  # ```
  class ServiceAccountGCSCredentialsProvider < RefreshingGCSCredentialsProvider
    # Default Google OAuth2 token exchange endpoint.
    DEFAULT_TOKEN_URI = "https://oauth2.googleapis.com/token"

    # Default OAuth2 scope (`https://www.googleapis.com/auth/devstorage.read_write`).
    DEFAULT_SCOPE = GCSJwt::DEFAULT_SCOPE

    # OAuth2 JWT Bearer grant type identifier (RFC 7523).
    GRANT_TYPE = "urn:ietf:params:oauth:grant-type:jwt-bearer"

    # Service account email address (`client_email`).
    getter client_email : String

    # OAuth2 token exchange URI (`token_uri`).
    getter token_uri : String

    # OAuth2 scope(s) requested during token exchange.
    getter scope : String

    # Optional private key identifier (`private_key_id`) included as JWT `kid`.
    getter private_key_id : String?

    # Connect/read/write timeout applied to token exchange HTTP requests.
    getter timeout : Time::Span

    @private_key : String
    @tls_context : OpenSSL::SSL::Context::Client?

    # Creates a service account credentials provider from explicit parameters.
    #
    # Raises `ArgumentError` if `client_email` or `private_key` is empty.
    def initialize(
      @client_email : String,
      @private_key : String,
      @token_uri : String = DEFAULT_TOKEN_URI,
      @scope : String = DEFAULT_SCOPE,
      @private_key_id : String? = nil,
      refresh_buffer : Time::Span = 5.minutes,
      @timeout : Time::Span = 10.seconds,
      @tls_context : OpenSSL::SSL::Context::Client? = nil,
    )
      super(refresh_buffer)
      raise ArgumentError.new("ServiceAccountGCSCredentialsProvider requires non-empty client_email") if @client_email.empty?
      raise ArgumentError.new("ServiceAccountGCSCredentialsProvider requires non-empty private_key") if @private_key.empty?
    end

    # Parses a GCP service account JSON string and returns a configured
    # `ServiceAccountGCSCredentialsProvider`.
    #
    # Extracts `client_email`, `private_key`, optional `private_key_id`, and
    # optional `token_uri` (overridable via the `token_uri` parameter; falls
    # back to `DEFAULT_TOKEN_URI`).
    #
    # Raises `ObjectStore::Error` if `client_email` or `private_key` is missing
    # or empty.
    #
    # ```
    # creds = ObjectStore::ServiceAccountGCSCredentialsProvider.from_json(
    #   ENV["GCP_SERVICE_ACCOUNT_JSON"],
    #   refresh_buffer: 5.minutes,
    # )
    # ```
    def self.from_json(
      json_str : String,
      scope : String = DEFAULT_SCOPE,
      token_uri : String? = nil,
      refresh_buffer : Time::Span = 5.minutes,
      timeout : Time::Span = 10.seconds,
      tls_context : OpenSSL::SSL::Context::Client? = nil,
    ) : self
      parsed = JSON.parse(json_str)
      email = parsed["client_email"]?.try(&.as_s?)
      key = parsed["private_key"]?.try(&.as_s?)
      if email.nil? || email.empty? || key.nil? || key.empty?
        raise Error.new("Service Account JSON must contain non-empty 'client_email' and 'private_key'")
      end
      uri = token_uri || parsed["token_uri"]?.try(&.as_s?) || DEFAULT_TOKEN_URI
      kid = parsed["private_key_id"]?.try(&.as_s?)
      new(
        client_email: email,
        private_key: key,
        token_uri: uri,
        scope: scope,
        private_key_id: kid,
        refresh_buffer: refresh_buffer,
        timeout: timeout,
        tls_context: tls_context,
      )
    end

    # Reads a GCP service account JSON key file from `path` and returns a
    # configured `ServiceAccountGCSCredentialsProvider`.
    #
    # ```
    # creds = ObjectStore::ServiceAccountGCSCredentialsProvider.from_file(
    #   "/etc/gcp/service-account.json",
    # )
    # ```
    def self.from_file(
      path : String,
      scope : String = DEFAULT_SCOPE,
      token_uri : String? = nil,
      refresh_buffer : Time::Span = 5.minutes,
      timeout : Time::Span = 10.seconds,
      tls_context : OpenSSL::SSL::Context::Client? = nil,
    ) : self
      from_json(
        File.read(path),
        scope: scope,
        token_uri: token_uri,
        refresh_buffer: refresh_buffer,
        timeout: timeout,
        tls_context: tls_context,
      )
    end

    # Builds a signed `RS256` JWT assertion for this service account.
    def build_assertion(now : Time = Time.utc, ttl_seconds : Int64 = 3600_i64) : String
      GCSJwt.build_service_account_assertion(
        client_email: @client_email,
        private_key_pem: @private_key,
        token_uri: @token_uri,
        scope: @scope,
        now: now,
        ttl_seconds: ttl_seconds,
        private_key_id: @private_key_id,
      )
    end

    # Exchanges a signed JWT assertion at `token_uri` for an OAuth2 access
    # token. Raises `ObjectStore::Error` on non-2xx or malformed responses.
    protected def fetch_token : GCSAccessToken
      now = Time.utc
      assertion = build_assertion(now: now)

      params = URI::Params.new
      params["grant_type"] = GRANT_TYPE
      params["assertion"] = assertion
      form_body = params.to_s

      uri = URI.parse(@token_uri)
      host = uri.host || raise Error.new("Invalid OAuth2 token_uri: #{@token_uri.inspect}")
      port = uri.port
      tls : Bool | OpenSSL::SSL::Context::Client = if uri.scheme == "https"
        @tls_context || true
      else
        false
      end
      req_path = uri.request_target

      client = HTTP::Client.new(host, port: port, tls: tls)
      client.connect_timeout = @timeout
      client.read_timeout = @timeout
      client.write_timeout = @timeout
      begin
        headers = HTTP::Headers{
          "Content-Type" => "application/x-www-form-urlencoded",
          "Accept"       => "application/json",
        }
        resp = client.post(req_path, headers: headers, body: form_body)
        unless resp.success?
          raise Error.new("GCS Service Account OAuth2 token exchange failed (#{resp.status_code}): #{resp.body}")
        end

        parsed = JSON.parse(resp.body)
        tok = parsed["access_token"]?.try(&.as_s?)
        if tok.nil? || tok.empty?
          raise Error.new("GCS Service Account OAuth2 response missing access_token")
        end
        token_type = parsed["token_type"]?.try(&.as_s?) || "Bearer"
        expires_in = parsed["expires_in"]?.try(&.as_i64?)
        expires_at = expires_in ? (now + expires_in.seconds) : nil

        GCSAccessToken.new(
          access_token: tok,
          token_type: token_type,
          expires_at: expires_at,
        )
      ensure
        client.close rescue nil
      end
    end
  end

  # GCE / GKE Workload Identity Metadata Server credentials provider.
  #
  # Fetches OAuth2 tokens via:
  # `GET /computeMetadata/v1/instance/service-accounts/<service_account>/token`
  # with the required `Metadata-Flavor: Google` header, caching and proactively
  # refreshing tokens before expiration.
  #
  # ```
  # creds = ObjectStore::MetadataServerGCSCredentialsProvider.new(
  #   service_account: "default",
  #   scopes: "https://www.googleapis.com/auth/devstorage.read_write",
  # )
  # store = ObjectStore::GCS.new(bucket: "analytics-lake", credentials_provider: creds)
  # ```
  class MetadataServerGCSCredentialsProvider < RefreshingGCSCredentialsProvider
    # Default GCE / GKE metadata server base URL.
    DEFAULT_ENDPOINT = "http://metadata.google.internal"

    # Default metadata service account alias (`"default"`).
    DEFAULT_SERVICE_ACCOUNT = "default"

    # Metadata server base URL.
    getter endpoint : String

    # Service account email or `"default"` alias queried on the metadata server.
    getter service_account : String

    # Optional comma-separated scopes query parameter.
    getter scopes : String?

    # Connect/read/write timeout applied to metadata HTTP requests.
    getter timeout : Time::Span

    # Creates a metadata server credentials provider.
    def initialize(
      @endpoint : String = DEFAULT_ENDPOINT,
      @service_account : String = DEFAULT_SERVICE_ACCOUNT,
      @scopes : String? = nil,
      refresh_buffer : Time::Span = 5.minutes,
      @timeout : Time::Span = 2.seconds,
    )
      super(refresh_buffer)
    end

    # Queries the metadata server token endpoint and returns a fresh
    # `GCSAccessToken`. Raises `ObjectStore::Error` on failure.
    protected def fetch_token : GCSAccessToken
      now = Time.utc
      uri = URI.parse(@endpoint)
      host = uri.host || raise Error.new("Invalid GCE metadata endpoint: #{@endpoint.inspect}")
      port = uri.port
      tls = uri.scheme == "https"
      base_path = uri.path.rstrip('/')

      encoded_sa = URI.encode_path_segment(@service_account)
      path = "#{base_path}/computeMetadata/v1/instance/service-accounts/#{encoded_sa}/token"
      if sc = @scopes
        unless sc.empty?
          params = URI::Params.new
          params["scopes"] = sc
          path = "#{path}?#{params}"
        end
      end

      client = HTTP::Client.new(host, port: port, tls: tls)
      client.connect_timeout = @timeout
      client.read_timeout = @timeout
      client.write_timeout = @timeout
      begin
        headers = HTTP::Headers{
          "Metadata-Flavor" => "Google",
          "Accept"          => "application/json",
        }
        resp = client.get(path, headers: headers)
        unless resp.success?
          raise Error.new("GCE Metadata Server token request failed (#{resp.status_code}): #{resp.body}")
        end

        parsed = JSON.parse(resp.body)
        tok = parsed["access_token"]?.try(&.as_s?)
        if tok.nil? || tok.empty?
          raise Error.new("GCE Metadata Server response missing access_token")
        end
        token_type = parsed["token_type"]?.try(&.as_s?) || "Bearer"
        expires_in = parsed["expires_in"]?.try(&.as_i64?)
        expires_at = expires_in ? (now + expires_in.seconds) : nil

        GCSAccessToken.new(
          access_token: tok,
          token_type: token_type,
          expires_at: expires_at,
        )
      ensure
        client.close rescue nil
      end
    end
  end

  # Composite credential provider that tries multiple `GCSCredentialsProvider`s
  # in order until one succeeds.
  #
  # ```
  # chain = ObjectStore::GCSCredentialsProviderChain.default
  # store = ObjectStore::GCS.new(bucket: "analytics-lake", credentials_provider: chain)
  # ```
  class GCSCredentialsProviderChain
    include GCSCredentialsProvider

    # Ordered list of providers attempted by `#access_token`.
    getter providers : Array(GCSCredentialsProvider)

    # Creates a chain from an explicit ordered array of providers.
    def initialize(@providers : Array(GCSCredentialsProvider))
    end

    # Builds the default GCP credential discovery chain:
    #
    # 1. `GCS_ACCESS_TOKEN` env var -> `StaticGCSCredentialsProvider`
    # 2. `GOOGLE_APPLICATION_CREDENTIALS` env var (if the file exists) -> `ServiceAccountGCSCredentialsProvider.from_file`
    # 3. `GCS_EMULATOR_HOST` / `STORAGE_EMULATOR_HOST` -> `AnonymousGCSCredentialsProvider`
    # 4. GCE / GKE Workload Identity -> `MetadataServerGCSCredentialsProvider`
    #
    # ```
    # creds = ObjectStore::GCSCredentialsProviderChain.default
    # ```
    def self.default(
      emulator_host : String? = ENV["GCS_EMULATOR_HOST"]? || ENV["STORAGE_EMULATOR_HOST"]?,
      metadata_endpoint : String = MetadataServerGCSCredentialsProvider::DEFAULT_ENDPOINT,
    ) : self
      chain = [] of GCSCredentialsProvider

      if token = ENV["GCS_ACCESS_TOKEN"]?
        unless token.empty?
          chain << StaticGCSCredentialsProvider.new(token)
        end
      end

      if sa_path = ENV["GOOGLE_APPLICATION_CREDENTIALS"]?
        unless sa_path.empty?
          if File.exists?(sa_path)
            chain << ServiceAccountGCSCredentialsProvider.from_file(sa_path)
          end
        end
      end

      if emu = emulator_host
        unless emu.empty?
          chain << AnonymousGCSCredentialsProvider.new
        end
      end

      chain << MetadataServerGCSCredentialsProvider.new(endpoint: metadata_endpoint)
      new(chain)
    end

    # Returns the `GCSAccessToken` from the first provider in `#providers` that
    # succeeds. Raises `ObjectStore::Error` aggregating all provider errors if
    # every provider fails.
    def access_token : GCSAccessToken
      errors = [] of String
      @providers.each do |provider|
        begin
          return provider.access_token
        rescue ex
          errors << "#{provider.class.name}: #{ex.message}"
        end
      end
      raise Error.new("No GCS credentials available from provider chain (#{errors.join("; ")})")
    end

    # Calls `#invalidate` on every provider in `#providers`.
    def invalidate : Nil
      @providers.each(&.invalidate)
    end
  end
end
