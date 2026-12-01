require "openssl/cipher"
require "./lib_crypto"

class OpenSSL::Cipher
  {% unless @type.has_method?(:auth_data=) %}
    # Authenticates additional data (AAD) for an AEAD cipher such as AES-GCM.
    # Set the key and IV first, then supply AAD before processing the payload.
    # Encryption and decryption must use the same AAD. For AES-GCM, repeated calls append bytes.
    def auth_data=(data : Bytes | String) : Bytes | String
      raise Error.new("Cipher is not authenticated") unless authenticated?
      slice = data.to_slice
      return data if slice.empty?

      if LibCrypto.evp_cipherupdate(@ctx, nil, out _, slice, slice.size) != 1
        raise Error.new("EVP_CipherUpdate")
      end
      data
    end
  {% end %}

  {% unless @type.has_method?(:gcm_tag) %}
    # Returns the authentication tag after encryption has finished with `#final`.
    def gcm_tag : Bytes
      raise Error.new("Cipher is not authenticated") unless authenticated?
      tag = Bytes.new(LibCrypto::EVP_GCM_TLS_TAG_LEN)
      if LibCrypto.evp_cipher_ctx_ctrl(@ctx, LibCrypto::EVP_CTRL_GCM_GET_TAG, tag.size, tag.to_unsafe.as(Void*)) != 1
        raise Error.new("EVP_CIPHER_CTX_ctrl GET_TAG")
      end
      tag
    end

    # Supplies the expected tag before calling `#final` during AES-GCM decryption.
    def gcm_tag=(tag : Bytes) : Bytes
      raise Error.new("Cipher is not authenticated") unless authenticated?
      if LibCrypto.evp_cipher_ctx_ctrl(@ctx, LibCrypto::EVP_CTRL_GCM_SET_TAG, tag.size, tag.to_unsafe.as(Void*)) != 1
        raise Error.new("EVP_CIPHER_CTX_ctrl SET_TAG")
      end
      tag
    end
  {% end %}
end
