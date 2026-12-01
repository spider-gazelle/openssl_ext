require "./spec_helper"

describe OpenSSL::Cipher do
  # McGrew and Viega, The Galois/Counter Mode of Operation, test case 4.
  key = "feffe9928665731c6d6a8f9467308308".hexbytes
  iv = "cafebabefacedbaddecaf888".hexbytes
  aad = "feedfacedeadbeeffeedfacedeadbeefabaddad2".hexbytes
  plaintext = "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39".hexbytes
  ciphertext = "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091".hexbytes
  tag = "5bc94fbc3221a5db94fae95ae7121a47".hexbytes

  it "produces the expected AES-GCM ciphertext and tag with AAD" do
    cipher = OpenSSL::Cipher.new("aes-128-gcm")
    cipher.encrypt
    cipher.key = key
    cipher.iv = iv
    cipher.auth_data = ""
    cipher.auth_data = aad[0, 7]
    cipher.auth_data = aad[7..]

    (cipher.update(plaintext) + cipher.final).should eq(ciphertext)
    cipher.gcm_tag.should eq(tag)
  end

  it "decrypts and authenticates AES-GCM ciphertext with AAD" do
    cipher = OpenSSL::Cipher.new("aes-128-gcm")
    cipher.decrypt
    cipher.key = key
    cipher.iv = iv
    cipher.auth_data = String.new(aad)
    cipher.gcm_tag = tag

    (cipher.update(ciphertext) + cipher.final).should eq(plaintext)
  end

  it "rejects changed AAD during AES-GCM decryption" do
    cipher = OpenSSL::Cipher.new("aes-128-gcm")
    cipher.decrypt
    cipher.key = key
    cipher.iv = iv
    cipher.auth_data = "changed header"
    cipher.gcm_tag = tag
    cipher.update(ciphertext)

    expect_raises(OpenSSL::Cipher::Error) { cipher.final }
  end

  it "rejects AAD supplied after the AES-GCM payload" do
    cipher = OpenSSL::Cipher.new("aes-128-gcm")
    cipher.encrypt
    cipher.key = key
    cipher.iv = iv
    cipher.update(plaintext)

    expect_raises(OpenSSL::Cipher::Error) { cipher.auth_data = aad }
  end

  it "rejects AAD for a cipher without authentication" do
    cipher = OpenSSL::Cipher.new("aes-128-cbc")
    expect_raises(OpenSSL::Cipher::Error) { cipher.auth_data = aad }
  end
end
