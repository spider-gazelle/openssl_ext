require "./pkey"

module OpenSSL::PKey
  # Keys for pure EdDSA and ML-DSA signatures over complete messages.
  class OneShot
    enum Algorithm
      Ed25519
      Ed448
      MLDSA44
      MLDSA65
      MLDSA87

      def openssl_name : String
        case self
        in Ed25519 then "ED25519"
        in Ed448   then "ED448"
        in MLDSA44 then "ML-DSA-44"
        in MLDSA65 then "ML-DSA-65"
        in MLDSA87 then "ML-DSA-87"
        end
      end

      def supported? : Bool
        case self
        in Ed25519
          {{ LibCrypto.has_method?(:evp_pkey_new_raw_private_key) }}
        in Ed448
          {{ compare_versions(LibCrypto::OPENSSL_VERSION, "1.1.1") >= 0 }}
        in MLDSA44, MLDSA65, MLDSA87
          {{ compare_versions(LibCrypto::OPENSSL_VERSION, "3.5.0") >= 0 }}
        end
      end
    end

    class UnsupportedAlgorithmError < PKeyError; end

    getter algorithm : Algorithm

    private def initialize(@algorithm : Algorithm, @pkey : LibCrypto::EvpPKey*, @private_key : Bool)
    end

    # Load a PKCS#8 PEM private key or a raw private seed. Raw seeds require an
    # algorithm. For ML-DSA, a seed is 32 bytes.
    def self.from_private_key(key : String | Bytes, algorithm : Algorithm? = nil) : self
      load_key(key, algorithm, private_key: true)
    end

    # Load a SubjectPublicKeyInfo PEM key or a raw public key. Raw keys require
    # an algorithm.
    def self.from_public_key(key : String | Bytes, algorithm : Algorithm? = nil) : self
      load_key(key, algorithm, private_key: false)
    end

    def sign(data : String | Bytes) : Bytes
      raise PKeyError.new("Private key is needed", fetched: true) unless @private_key

      {% if LibCrypto.has_method?(:evp_digest_sign) %}
        with_digest_context do |ctx|
          message = data.to_slice
          size = LibC::SizeT.new(message.size)
          check LibCrypto.evp_digest_sign_init(ctx, nil, nil, nil, @pkey), "EVP_DigestSignInit"
          check LibCrypto.evp_digest_sign(ctx, nil, out length, message, size), "EVP_DigestSign"
          signature = Bytes.new(length)
          check LibCrypto.evp_digest_sign(ctx, signature, pointerof(length), message, size), "EVP_DigestSign"
          signature[0, length]
        end
      {% else %}
        self.class.raise_unsupported(@algorithm)
      {% end %}
    end

    def verify(signature : Bytes, data : String | Bytes) : Bool
      with_digest_context do |ctx|
        message = data.to_slice
        check LibCrypto.evp_digest_verify_init(ctx, nil, nil, nil, @pkey), "EVP_DigestVerifyInit"
        LibCrypto.evp_digest_verify(ctx, signature, LibC::SizeT.new(signature.size), message, LibC::SizeT.new(message.size)) == 1
      end
    end

    def raw_public_key : Bytes
      {% if LibCrypto.has_method?(:evp_pkey_get_raw_public_key) %}
        check LibCrypto.evp_pkey_get_raw_public_key(@pkey, nil, out length), "EVP_PKEY_get_raw_public_key"
        key = Bytes.new(length)
        check LibCrypto.evp_pkey_get_raw_public_key(@pkey, key, pointerof(length)), "EVP_PKEY_get_raw_public_key"
        key[0, length]
      {% else %}
        self.class.raise_unsupported(@algorithm)
      {% end %}
    end

    def public_pem : String
      io = IO::Memory.new
      bio = GETS_BIO.new(io)
      check LibCrypto.pem_write_bio_public_key(bio, @pkey), "PEM_write_bio_PUBKEY"
      io.to_s
    end

    def finalize
      LibCrypto.evp_pkey_free(@pkey)
    end

    private def self.load_key(key, algorithm, private_key)
      raise_unsupported(algorithm) if algorithm && !algorithm.supported?
      LibCrypto.err_clear_error
      if key.is_a?(String)
        pkey = read_pem(key, private_key)
      else
        raise ArgumentError.new("An algorithm is required for a raw key") unless algorithm
        pkey = import_raw_key(algorithm, key, private_key)
      end

      raise PKeyError.new("Could not load key") if pkey.null?
      begin
        if algorithm
          unless matches?(pkey, algorithm)
            raise PKeyError.new("Expected key type #{algorithm.openssl_name}", fetched: true)
          end
        else
          algorithm = Algorithm.values.find { |candidate| candidate.supported? && matches?(pkey, candidate) }
          raise UnsupportedAlgorithmError.new("Unsupported signature key type", fetched: true) unless algorithm
        end
        new(algorithm, pkey, private_key)
      rescue ex
        LibCrypto.evp_pkey_free(pkey)
        raise ex
      end
    ensure
      LibCrypto.err_clear_error
    end

    private def self.read_pem(key : String, private_key : Bool) : LibCrypto::EvpPKey*
      bio = GETS_BIO.new(IO::Memory.new(key))
      if private_key
        no_password = ->(_buf : LibC::Char*, _size : LibC::Int, _rwflag : LibC::Int, _data : Void*) { 0 }
        LibCrypto.pem_read_bio_private_key(bio, nil, no_password, nil)
      else
        LibCrypto.pem_read_bio_public_key(bio, nil, nil, nil)
      end
    end

    private def self.matches?(key : LibCrypto::EvpPKey*, algorithm : Algorithm) : Bool
      {% if LibCrypto.has_method?(:evp_pkey_is_a) %}
        LibCrypto.evp_pkey_is_a(key, algorithm.openssl_name) == 1
      {% else %}
        LibCrypto.evp_pkey_id(key) == edwards_nid(algorithm)
      {% end %}
    end

    private def self.import_raw_key(algorithm : Algorithm, key : Bytes, private_key : Bool) : LibCrypto::EvpPKey*
      {% if LibCrypto.has_method?(:evp_pkey_new_raw_public_key_ex) %}
        if algorithm.in?(Algorithm::MLDSA44, Algorithm::MLDSA65, Algorithm::MLDSA87)
          name = algorithm.openssl_name
          return import_ml_dsa_seed(name, key) if private_key
          return LibCrypto.evp_pkey_new_raw_public_key_ex(nil, name, nil, key, LibC::SizeT.new(key.size))
        end
      {% end %}

      {% if LibCrypto.has_method?(:evp_pkey_new_raw_public_key) %}
        nid = edwards_nid(algorithm)
        size = LibC::SizeT.new(key.size)
        if private_key
          LibCrypto.evp_pkey_new_raw_private_key(nid, nil, key, size)
        else
          LibCrypto.evp_pkey_new_raw_public_key(nid, nil, key, size)
        end
      {% else %}
        raise_unsupported(algorithm)
      {% end %}
    end

    private def self.edwards_nid(algorithm : Algorithm) : Int32
      # The RFC 8410 OIDs work across OpenSSL and LibreSSL key names.
      LibCrypto.obj_txt2nid(algorithm.ed25519? ? "1.3.101.112" : "1.3.101.113")
    end

    {% if LibCrypto.has_method?(:evp_pkey_keygen) %}
      private def self.import_ml_dsa_seed(name : String, seed : Bytes) : LibCrypto::EvpPKey*
        raise ArgumentError.new("Expected a 32-byte #{name} seed") unless seed.size == 32

        ctx = LibCrypto.evp_pkey_ctx_new_from_name(nil, name, nil)
        raise PKeyError.new("EVP_PKEY_CTX_new_from_name") if ctx.null?

        seed_param = LibCrypto.ossl_param_construct_octet_string("seed", seed, LibC::SizeT.new(seed.size))
        params = StaticArray[seed_param, LibCrypto.ossl_param_construct_end]
        raise PKeyError.new("EVP_PKEY_keygen_init") unless LibCrypto.evp_pkey_keygen_init(ctx) == 1
        raise PKeyError.new("EVP_PKEY_CTX_set_params") unless LibCrypto.evp_pkey_ctx_set_params(ctx, params.to_unsafe) == 1
        pkey = Pointer(LibCrypto::EvpPKey).null
        unless LibCrypto.evp_pkey_keygen(ctx, pointerof(pkey)) == 1
          LibCrypto.evp_pkey_free(pkey)
          raise PKeyError.new("EVP_PKEY_keygen")
        end
        pkey
      ensure
        LibCrypto.evp_pkey_ctx_free(ctx) if ctx
      end
    {% end %}

    protected def self.raise_unsupported(algorithm : Algorithm) : NoReturn
      requirement = case algorithm
                    in .ed25519? then "OpenSSL 1.1.1 or LibreSSL 3.7 or later"
                    in .ed448?   then "OpenSSL 1.1.1 or later"
                    in .mldsa44?, .mldsa65?, .mldsa87?
                      "OpenSSL 3.5 or later"
                    end
      raise UnsupportedAlgorithmError.new("#{algorithm.openssl_name} requires #{requirement}", fetched: true)
    end

    private def with_digest_context(&)
      LibCrypto.err_clear_error
      ctx = LibCrypto.evp_md_ctx_new
      raise PKeyError.new("EVP_MD_CTX_new") if ctx.null?
      yield ctx
    ensure
      LibCrypto.evp_md_ctx_free(ctx) if ctx
      LibCrypto.err_clear_error
    end

    private def check(result : Int32, function : String) : Nil
      raise PKeyError.new(function) unless result == 1
    end
  end
end
