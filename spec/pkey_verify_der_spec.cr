require "./spec_helper"

describe OpenSSL::PKey do
  it "verifies RSA signatures with a named digest" do
    key = OpenSSL::PKey::RSA.new(2048)
    message = "signed message".to_slice
    signature = key.sign(OpenSSL::Digest.new("SHA256"), message)
    public_key = Base64.decode(key.public_key.to_pem.lines.reject(&.starts_with?("-----")).join)

    OpenSSL::PKey.verify_der(public_key, signature, message, "SHA256").should be_true
    OpenSSL::PKey.verify_der(public_key, signature, "altered message".to_slice, "SHA256").should be_false
    OpenSSL::PKey.verify_der(public_key, signature, message, "invalid digest").should be_false
  end

  it "verifies Ed25519 without an external digest" do
    # RFC 8032, section 7.1, test vector 1, with a SubjectPublicKeyInfo header.
    public_key = "302a300506032b6570032100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a".hexbytes
    signature = ("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155" +
                 "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b").hexbytes
    message = Bytes.empty

    OpenSSL::PKey.verify_der(Bytes[0], signature, message, nil).should be_false
    LibCrypto.err_get_error.should eq 0
    OpenSSL::PKey.verify_der(public_key + Bytes[0], signature, message, nil).should be_false
    OpenSSL::PKey.verify_der(public_key, signature, Bytes[1], nil).should be_false
    OpenSSL::PKey.verify_der(public_key, signature, message, "SHA256").should be_false
    LibCrypto.err_get_error.should eq 0
    OpenSSL::PKey.verify_der(public_key, signature, message, nil).should be_true
  end
end
