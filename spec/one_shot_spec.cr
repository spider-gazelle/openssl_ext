require "./spec_helper"

describe OpenSSL::PKey::OneShot do
  it "signs and verifies the Ed25519 example from RFC 8032" do
    pending!("Ed25519 is unavailable") unless OpenSSL::PKey::OneShot::Algorithm::Ed25519.supported?

    seed = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60".hexbytes
    public_key = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a".hexbytes
    signature = ("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155" +
                 "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b").hexbytes

    signing_key = OpenSSL::PKey::OneShot.from_private_key(seed, :ed25519)
    signing_key.sign(Bytes.empty).should eq(signature)
    signing_key.raw_public_key.should eq(public_key)

    verification_key = OpenSSL::PKey::OneShot.from_public_key(signing_key.public_pem)
    verification_key.algorithm.should eq(OpenSSL::PKey::OneShot::Algorithm::Ed25519)
    verification_key.raw_public_key.should eq(public_key)
    verification_key.verify(signature, Bytes.empty).should be_true
    verification_key.verify(signature, "altered").should be_false
    expect_raises(OpenSSL::PKey::PKeyError, /Private key is needed/) { verification_key.sign(Bytes.empty) }
  end

  it "rejects a PEM key from another algorithm" do
    pending!("Ed25519 is unavailable") unless OpenSSL::PKey::OneShot::Algorithm::Ed25519.supported?

    rsa = OpenSSL::PKey::RSA.new(2048)
    expect_raises(OpenSSL::PKey::PKeyError, /Expected key type ED25519/) do
      OpenSSL::PKey::OneShot.from_public_key(rsa.public_key.to_pem, :ed25519)
    end
  end

  it "reports the OpenSSL requirement or signs with ML-DSA" do
    seed = Bytes.new(32, 0)
    algorithm = OpenSSL::PKey::OneShot::Algorithm::MLDSA44
    if algorithm.supported?
      signing_key = OpenSSL::PKey::OneShot.from_private_key(seed, algorithm)
      verification_key = OpenSSL::PKey::OneShot.from_public_key(signing_key.raw_public_key, algorithm)
      message = "signed message"
      signature = signing_key.sign(message)
      signature.size.should eq(2420)
      verification_key.verify(signature, message).should be_true
    else
      expect_raises(OpenSSL::PKey::OneShot::UnsupportedAlgorithmError, /requires OpenSSL 3.5/) do
        OpenSSL::PKey::OneShot.from_private_key(seed, algorithm)
      end
    end
  end
end
