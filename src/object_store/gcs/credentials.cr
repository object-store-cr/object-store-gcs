require "http/client"
require "json"
require "openssl"
require "sync"
require "uri"
require "object-store"
require "./jwt"

module ObjectStore
  # Immutable OAuth2 access token snapshot with optional expiration.
  struct GCSAccessToken
    getter access_token : String
    getter token_type : String
    getter expires_at : Time?

    def initialize(
      @access_token : String,
      @token_type : String = "Bearer",
      @expires_at : Time? = nil,
    )
    end

    # Returns `true` if the token has an expiration timestamp and is within
    # `buffer` of expiring (or already expired).
    def expired?(buffer : Time::Span = 60.seconds, now : Time = Time.utc) : Bool
      if exp = @expires_at
        now + buffer >= exp
      else
        false
      end
    end

    # Returns `"<token_type> <access_token>"` or `nil` for anonymous tokens.
    def authorization_header : String?
      return nil if @access_token.empty?
      "#{@token_type} #{@access_token}"
    end
  end

  # Interface for pluggable GCS OAuth2 credential providers.
  module GCSCredentialsProvider
    abstract def access_token : GCSAccessToken

    def authorization_header : String?
      access_token.authorization_header
    end

    def invalidate : Nil
    end
  end

  # Static OAuth2 Bearer token provider with optional expiry.
  class StaticGCSCredentialsProvider
    include GCSCredentialsProvider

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

    def initialize(@token : GCSAccessToken)
    end

    def access_token : GCSAccessToken
      @token
    end
  end

  # Anonymous credential provider for public buckets and emulators (e.g. `fake-gcs-server`).
  class AnonymousGCSCredentialsProvider
    include GCSCredentialsProvider

    EMPTY_TOKEN = GCSAccessToken.new("", "")

    def access_token : GCSAccessToken
      EMPTY_TOKEN
    end

    def authorization_header : String?
      nil
    end
  end

  # Thread-safe caching base class that proactively refreshes OAuth2 tokens
  # before they expire.
  abstract class RefreshingGCSCredentialsProvider
    include GCSCredentialsProvider

    getter refresh_buffer : Time::Span

    @lock = Sync::RWLock.new
    @refresh_mutex = Sync::Mutex.new
    @refreshing = Atomic(Bool).new(false)
    @refresh_count = Atomic(Int64).new(0_i64)
    @cached : GCSAccessToken?

    def initialize(@refresh_buffer : Time::Span = 5.minutes)
    end

    def refresh_count : Int64
      @refresh_count.get
    end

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

    protected abstract def fetch_token : GCSAccessToken
  end

  # GCP Service Account JSON OAuth2 JWT Bearer credentials provider.
  #
  # Parses `client_email`, `private_key`, and `token_uri` from a GCP service
  # account JSON key file, creates an RS256-signed JWT assertion via OpenSSL
  # `EVP_PKEY`, and exchanges it at `token_uri` using
  # `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer` with thread-safe
  # caching and proactive refresh.
  class ServiceAccountGCSCredentialsProvider < RefreshingGCSCredentialsProvider
    DEFAULT_TOKEN_URI = "https://oauth2.googleapis.com/token"
    DEFAULT_SCOPE     = GCSJwt::DEFAULT_SCOPE
    GRANT_TYPE        = "urn:ietf:params:oauth:grant-type:jwt-bearer"

    getter client_email : String
    getter token_uri : String
    getter scope : String
    getter private_key_id : String?
    getter timeout : Time::Span

    @private_key : String
    @tls_context : OpenSSL::SSL::Context::Client?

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
  # with required header `Metadata-Flavor: Google`.
  class MetadataServerGCSCredentialsProvider < RefreshingGCSCredentialsProvider
    DEFAULT_ENDPOINT        = "http://metadata.google.internal"
    DEFAULT_SERVICE_ACCOUNT = "default"

    getter endpoint : String
    getter service_account : String
    getter scopes : String?
    getter timeout : Time::Span

    def initialize(
      @endpoint : String = DEFAULT_ENDPOINT,
      @service_account : String = DEFAULT_SERVICE_ACCOUNT,
      @scopes : String? = nil,
      refresh_buffer : Time::Span = 5.minutes,
      @timeout : Time::Span = 2.seconds,
    )
      super(refresh_buffer)
    end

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

  # Tries multiple `GCSCredentialsProvider`s in order until one succeeds.
  class GCSCredentialsProviderChain
    include GCSCredentialsProvider

    getter providers : Array(GCSCredentialsProvider)

    def initialize(@providers : Array(GCSCredentialsProvider))
    end

    # Builds the default GCP credential discovery chain:
    # 1. `GCS_ACCESS_TOKEN` env var -> `StaticGCSCredentialsProvider`
    # 2. `GOOGLE_APPLICATION_CREDENTIALS` env var -> `ServiceAccountGCSCredentialsProvider`
    # 3. `GCS_EMULATOR_HOST` / `STORAGE_EMULATOR_HOST` -> `AnonymousGCSCredentialsProvider`
    # 4. GCE / GKE Workload Identity -> `MetadataServerGCSCredentialsProvider`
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

    def invalidate : Nil
      @providers.each(&.invalidate)
    end
  end
end
