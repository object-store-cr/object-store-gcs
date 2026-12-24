require "base64"
require "json"
require "openssl"
require "object-store"

module ObjectStore
  # Pure-OpenSSL RSA-SHA256 (`RS256`) JWT signing and verification helpers for
  # Google Cloud Service Account OAuth2 JWT Bearer assertions.
  #
  # Resolves OpenSSL EVP/PEM symbols dynamically via `dlsym(RTLD_DEFAULT, ...)`
  # so it works across OpenSSL 1.1/3.x/4.x and never collides with third-party
  # `LibCrypto` C-symbol redeclarations (e.g. `openssl_ext`) regardless of
  # require order.
  #
  # ```
  # assertion = ObjectStore::GCSJwt.build_service_account_assertion(
  #   client_email: "svc@my-project.iam.gserviceaccount.com",
  #   private_key_pem: pem_key,
  #   token_uri: "https://oauth2.googleapis.com/token",
  # )
  # ```
  module GCSJwt
    # Default OAuth2 scope granting full read/write access to GCS objects.
    DEFAULT_SCOPE = "https://www.googleapis.com/auth/devstorage.read_write"

    # :nodoc:
    private module CryptoSymbols
      alias EVP_PKEY = Void*
      alias EVP_MD = LibCrypto::EVP_MD
      alias EVP_MD_CTX = LibCrypto::EVP_MD_CTX
      alias BIO = LibCrypto::Bio*

      # :nodoc:
      {% if flag?(:linux) %}
        @[Link("dl")]
      {% end %}
      lib LibDl
        {% if flag?(:darwin) %}
          RTLD_DEFAULT = Pointer(Void).new(0xfffffffffffffffe_u64)
        {% else %}
          RTLD_DEFAULT = Pointer(Void).null
        {% end %}
        fun dlsym(handle : Void*, symbol : LibC::Char*) : Void*
      end

      private def self.resolve(name : String) : Void*
        ptr = LibDl.dlsym(LibDl::RTLD_DEFAULT, name)
        raise Error.new("GCSJwt: OpenSSL symbol #{name} not found in linked libcrypto") if ptr.null?
        ptr
      end

      @@ptr_bio_new_mem_buf = Atomic(Void*).new(Pointer(Void).null)
      @@ptr_pem_read_bio_private_key = Atomic(Void*).new(Pointer(Void).null)
      @@ptr_pem_read_bio_pubkey = Atomic(Void*).new(Pointer(Void).null)
      @@ptr_evp_pkey_free = Atomic(Void*).new(Pointer(Void).null)
      @@ptr_evp_digest_sign_init = Atomic(Void*).new(Pointer(Void).null)
      @@ptr_evp_digest_sign_final = Atomic(Void*).new(Pointer(Void).null)
      @@ptr_evp_digest_verify_init = Atomic(Void*).new(Pointer(Void).null)
      @@ptr_evp_digest_verify_final = Atomic(Void*).new(Pointer(Void).null)

      private def self.resolve_cached(slot : Pointer(Atomic(Void*)), name : String) : Void*
        ptr = slot.value.get(:acquire)
        return ptr unless ptr.null?
        resolved = resolve(name)
        slot.value.set(resolved, :release)
        resolved
      end

      def self.bio_new_mem_buf(buf : Void*, len : LibC::Int) : BIO
        fn = Proc(Void*, LibC::Int, BIO).new(resolve_cached(pointerof(@@ptr_bio_new_mem_buf), "BIO_new_mem_buf"), Pointer(Void).null)
        fn.call(buf, len)
      end

      def self.pem_read_bio_private_key(bp : BIO, x : Void**, cb : Void*, u : Void*) : EVP_PKEY
        fn = Proc(BIO, Void**, Void*, Void*, EVP_PKEY).new(resolve_cached(pointerof(@@ptr_pem_read_bio_private_key), "PEM_read_bio_PrivateKey"), Pointer(Void).null)
        fn.call(bp, x, cb, u)
      end

      def self.pem_read_bio_pubkey(bp : BIO, x : Void**, cb : Void*, u : Void*) : EVP_PKEY
        fn = Proc(BIO, Void**, Void*, Void*, EVP_PKEY).new(resolve_cached(pointerof(@@ptr_pem_read_bio_pubkey), "PEM_read_bio_PUBKEY"), Pointer(Void).null)
        fn.call(bp, x, cb, u)
      end

      def self.evp_pkey_free(pkey : EVP_PKEY) : Void
        fn = Proc(EVP_PKEY, Void).new(resolve_cached(pointerof(@@ptr_evp_pkey_free), "EVP_PKEY_free"), Pointer(Void).null)
        fn.call(pkey)
      end

      def self.evp_digest_sign_init(ctx : EVP_MD_CTX, pctx : Void**, type : EVP_MD, e : Void*, pkey : EVP_PKEY) : LibC::Int
        fn = Proc(EVP_MD_CTX, Void**, EVP_MD, Void*, EVP_PKEY, LibC::Int).new(resolve_cached(pointerof(@@ptr_evp_digest_sign_init), "EVP_DigestSignInit"), Pointer(Void).null)
        fn.call(ctx, pctx, type, e, pkey)
      end

      def self.evp_digest_sign_final(ctx : EVP_MD_CTX, sigret : UInt8*, siglen : LibC::SizeT*) : LibC::Int
        fn = Proc(EVP_MD_CTX, UInt8*, LibC::SizeT*, LibC::Int).new(resolve_cached(pointerof(@@ptr_evp_digest_sign_final), "EVP_DigestSignFinal"), Pointer(Void).null)
        fn.call(ctx, sigret, siglen)
      end

      def self.evp_digest_verify_init(ctx : EVP_MD_CTX, pctx : Void**, type : EVP_MD, e : Void*, pkey : EVP_PKEY) : LibC::Int
        fn = Proc(EVP_MD_CTX, Void**, EVP_MD, Void*, EVP_PKEY, LibC::Int).new(resolve_cached(pointerof(@@ptr_evp_digest_verify_init), "EVP_DigestVerifyInit"), Pointer(Void).null)
        fn.call(ctx, pctx, type, e, pkey)
      end

      def self.evp_digest_verify_final(ctx : EVP_MD_CTX, sig : UInt8*, siglen : LibC::SizeT) : LibC::Int
        fn = Proc(EVP_MD_CTX, UInt8*, LibC::SizeT, LibC::Int).new(resolve_cached(pointerof(@@ptr_evp_digest_verify_final), "EVP_DigestVerifyFinal"), Pointer(Void).null)
        fn.call(ctx, sig, siglen)
      end
    end

    # Signs `data` with the PEM-encoded RSA private key using SHA-256 (`RS256`).
    #
    # Returns the raw binary signature bytes. Raises `ObjectStore::Error` if
    # `private_key_pem` cannot be parsed or an OpenSSL EVP signing operation fails.
    #
    # ```
    # sig = ObjectStore::GCSJwt.sign_rs256(private_key_pem, "header.claims".to_slice)
    # ```
    def self.sign_rs256(private_key_pem : String, data : Bytes) : Bytes
      pem_bytes = private_key_pem.to_slice
      bio = CryptoSymbols.bio_new_mem_buf(pem_bytes.to_unsafe.as(Void*), pem_bytes.size)
      raise Error.new("GCSJwt: failed to allocate OpenSSL BIO: #{last_openssl_error}") if bio.null?

      pkey = CryptoSymbols::EVP_PKEY.null
      md_ctx = Pointer(LibCrypto::EVP_MD_CTX_Struct).null
      begin
        pkey = CryptoSymbols.pem_read_bio_private_key(bio, Pointer(Void*).null, Pointer(Void).null, Pointer(Void).null)
        if pkey.null?
          raise Error.new("GCSJwt: failed to parse RSA private key PEM: #{last_openssl_error}")
        end

        md_ctx = LibCrypto.evp_md_ctx_new
        raise Error.new("GCSJwt: failed to allocate EVP_MD_CTX: #{last_openssl_error}") if md_ctx.null?

        rc = CryptoSymbols.evp_digest_sign_init(md_ctx, Pointer(Void*).null, LibCrypto.evp_sha256, Pointer(Void).null, pkey)
        raise Error.new("GCSJwt: EVP_DigestSignInit failed: #{last_openssl_error}") if rc != 1

        rc = LibCrypto.evp_digestupdate(md_ctx, data.to_unsafe, data.size.to_u64)
        raise Error.new("GCSJwt: EVP_DigestUpdate failed: #{last_openssl_error}") if rc != 1

        sig_len = 0_u64
        rc = CryptoSymbols.evp_digest_sign_final(md_ctx, Pointer(UInt8).null, pointerof(sig_len))
        raise Error.new("GCSJwt: EVP_DigestSignFinal (size query) failed: #{last_openssl_error}") if rc != 1

        sig = Bytes.new(sig_len.to_i32)
        rc = CryptoSymbols.evp_digest_sign_final(md_ctx, sig.to_unsafe, pointerof(sig_len))
        raise Error.new("GCSJwt: EVP_DigestSignFinal failed: #{last_openssl_error}") if rc != 1

        sig[0, sig_len.to_i32]
      ensure
        LibCrypto.evp_md_ctx_free(md_ctx) unless md_ctx.null?
        CryptoSymbols.evp_pkey_free(pkey) unless pkey.null?
        LibCrypto.BIO_free(bio) unless bio.null?
      end
    end

    # Verifies an `RS256` signature against `data` using a PEM-encoded public or
    # private RSA key.
    #
    # Returns `true` when `signature` is valid for `data`, or `false` otherwise.
    # Raises `ObjectStore::Error` if `key_pem` cannot be parsed as a PEM key.
    #
    # ```
    # sig = ObjectStore::GCSJwt.sign_rs256(private_key_pem, "payload".to_slice)
    # valid = ObjectStore::GCSJwt.verify_rs256(public_key_pem, "payload".to_slice, sig)
    # ```
    def self.verify_rs256(key_pem : String, data : Bytes, signature : Bytes) : Bool
      pem_bytes = key_pem.to_slice
      bio = CryptoSymbols.bio_new_mem_buf(pem_bytes.to_unsafe.as(Void*), pem_bytes.size)
      raise Error.new("GCSJwt: failed to allocate OpenSSL BIO: #{last_openssl_error}") if bio.null?

      pkey = CryptoSymbols::EVP_PKEY.null
      md_ctx = Pointer(LibCrypto::EVP_MD_CTX_Struct).null
      begin
        pkey = CryptoSymbols.pem_read_bio_pubkey(bio, Pointer(Void*).null, Pointer(Void).null, Pointer(Void).null)
        if pkey.null?
          while LibCrypto.err_get_error != 0
          end
          LibCrypto.BIO_free(bio)
          bio = CryptoSymbols.bio_new_mem_buf(pem_bytes.to_unsafe.as(Void*), pem_bytes.size)
          raise Error.new("GCSJwt: failed to allocate OpenSSL BIO") if bio.null?
          pkey = CryptoSymbols.pem_read_bio_private_key(bio, Pointer(Void*).null, Pointer(Void).null, Pointer(Void).null)
        end
        if pkey.null?
          raise Error.new("GCSJwt: failed to parse RSA key PEM: #{last_openssl_error}")
        end

        md_ctx = LibCrypto.evp_md_ctx_new
        raise Error.new("GCSJwt: failed to allocate EVP_MD_CTX") if md_ctx.null?

        rc = CryptoSymbols.evp_digest_verify_init(md_ctx, Pointer(Void*).null, LibCrypto.evp_sha256, Pointer(Void).null, pkey)
        return false if rc != 1

        rc = LibCrypto.evp_digestupdate(md_ctx, data.to_unsafe, data.size.to_u64)
        return false if rc != 1

        rc = CryptoSymbols.evp_digest_verify_final(md_ctx, signature.to_unsafe, signature.size.to_u64)
        rc == 1
      ensure
        LibCrypto.evp_md_ctx_free(md_ctx) unless md_ctx.null?
        CryptoSymbols.evp_pkey_free(pkey) unless pkey.null?
        LibCrypto.BIO_free(bio) unless bio.null?
      end
    end

    # Builds and `RS256`-signs a Google OAuth2 Service Account JWT assertion
    # (`header.claims.signature` using URL-safe Base64 without padding).
    #
    # Populates the standard JWT header (`alg`, `typ`, and optional `kid` when
    # `private_key_id` is non-empty) and Google OAuth2 claim set (`iss`,
    # `scope`, `aud`, `iat`, `exp`).
    #
    # - `client_email`: Service account email address (`iss` claim).
    # - `private_key_pem`: PEM-encoded RSA private key used to sign the token.
    # - `token_uri`: OAuth2 token endpoint URL (`aud` claim).
    # - `scope`: Space-delimited OAuth2 scope(s) (defaults to `DEFAULT_SCOPE`).
    # - `now`: Timestamp used for `iat` (defaults to `Time.utc`).
    # - `ttl_seconds`: Assertion lifetime in seconds added to `iat` for `exp`
    #   (defaults to `3600_i64`).
    # - `private_key_id`: Optional key ID (`kid` header).
    #
    # ```
    # jwt = ObjectStore::GCSJwt.build_service_account_assertion(
    #   client_email: "svc@my-project.iam.gserviceaccount.com",
    #   private_key_pem: pem_key,
    #   token_uri: "https://oauth2.googleapis.com/token",
    #   private_key_id: "key-123",
    # )
    # ```
    def self.build_service_account_assertion(
      client_email : String,
      private_key_pem : String,
      token_uri : String,
      scope : String = DEFAULT_SCOPE,
      now : Time = Time.utc,
      ttl_seconds : Int64 = 3600_i64,
      private_key_id : String? = nil,
    ) : String
      iat = now.to_unix
      exp = iat + ttl_seconds

      header_json = JSON.build do |json|
        json.object do
          json.field "alg", "RS256"
          json.field "typ", "JWT"
          if kid = private_key_id
            json.field "kid", kid unless kid.empty?
          end
        end
      end

      claims_json = JSON.build do |json|
        json.object do
          json.field "iss", client_email
          json.field "scope", scope
          json.field "aud", token_uri
          json.field "iat", iat
          json.field "exp", exp
        end
      end

      header_b64 = Base64.urlsafe_encode(header_json, padding: false)
      claims_b64 = Base64.urlsafe_encode(claims_json, padding: false)
      signing_input = "#{header_b64}.#{claims_b64}"

      signature = sign_rs256(private_key_pem, signing_input.to_slice)
      sig_b64 = Base64.urlsafe_encode(signature, padding: false)
      "#{signing_input}.#{sig_b64}"
    end

    private def self.last_openssl_error : String
      code = LibCrypto.err_get_error
      return "unknown OpenSSL error" if code == 0
      while LibCrypto.err_get_error != 0
      end
      buf = uninitialized StaticArray(LibC::Char, 256)
      ptr = LibCrypto.err_error_string(code, buf.to_unsafe)
      ptr.null? ? "OpenSSL error #{code}" : String.new(ptr)
    end
  end
end
