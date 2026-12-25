/*
 * Copyright (C) 2020 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#define LOG_TAG "keystore2"

#include "crypto.hpp"

#include "certificate_utils.h"

#include <android-base/properties.h>
#include <assert.h>
#include <log/log.h>
#include <openssl/aes.h>
#include <openssl/asn1.h>
#include <openssl/bn.h>
#include <openssl/bytestring.h>
#include <openssl/ec.h>
#include <openssl/ec_key.h>
#include <openssl/ecdh.h>
#include <openssl/evp.h>
#include <openssl/hkdf.h>
#include <openssl/hmac.h>
#include <openssl/mem.h>
#include <openssl/obj.h>
#include <openssl/pkcs8.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/sha.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <algorithm>
#include <array>
#include <cstdio>
#include <ctime>
#include <memory>
#include <mutex>
#include <vector>

// Copied from system/security/keystore/blob.h.

constexpr size_t kGcmTagLength = 128 / 8;
constexpr size_t kAes128KeySizeBytes = 128 / 8;

// Copied from system/security/keystore/blob.cpp.

#if defined(__clang__)
#define OPTNONE __attribute__((optnone))
#elif defined(__GNUC__)
#define OPTNONE __attribute__((optimize("O0")))
#else
#error Need a definition for OPTNONE
#endif

class ArrayEraser {
  public:
    ArrayEraser(uint8_t* arr, size_t size) : mArr(arr), mSize(size) {}
    OPTNONE ~ArrayEraser() { std::fill(mArr, mArr + mSize, 0); }

  private:
    volatile uint8_t* mArr;
    size_t mSize;
};

/**
 * Returns a EVP_CIPHER appropriate for the given key size.
 */
const EVP_CIPHER* getAesCipherForKey(size_t key_size) {
    const EVP_CIPHER* cipher = EVP_aes_256_gcm();
    if (key_size == kAes128KeySizeBytes) {
        cipher = EVP_aes_128_gcm();
    }
    return cipher;
}

bool hmacSha256(const uint8_t* key, size_t key_size, const uint8_t* msg, size_t msg_size,
                uint8_t* out, size_t out_size) {
    const EVP_MD* digest = EVP_sha256();
    unsigned int actual_out_size = out_size;
    uint8_t* p = HMAC(digest, key, key_size, msg, msg_size, out, &actual_out_size);
    return (p != nullptr);
}

bool randomBytes(uint8_t* out, size_t len) {
    return RAND_bytes(out, len);
}

/*
 * Encrypt 'len' data at 'in' with AES-GCM, using 128-bit or 256-bit key at 'key', 96-bit IV at
 * 'iv' and write output to 'out' (which may be the same location as 'in') and 128-bit tag to
 * 'tag'.
 */
bool AES_gcm_encrypt(const uint8_t* in, uint8_t* out, size_t len, const uint8_t* key,
                     size_t key_size, const uint8_t* iv, uint8_t* tag) {

    // There can be 128-bit and 256-bit keys
    const EVP_CIPHER* cipher = getAesCipherForKey(key_size);

    bssl::UniquePtr<EVP_CIPHER_CTX> ctx(EVP_CIPHER_CTX_new());

    EVP_EncryptInit_ex(ctx.get(), cipher, nullptr /* engine */, key, iv);
    EVP_CIPHER_CTX_set_padding(ctx.get(), 0 /* no padding needed with GCM */);

    std::vector<uint8_t> out_tmp(len);
    uint8_t* out_pos = out_tmp.data();
    int out_len;

    EVP_EncryptUpdate(ctx.get(), out_pos, &out_len, in, len);
    out_pos += out_len;
    EVP_EncryptFinal_ex(ctx.get(), out_pos, &out_len);
    out_pos += out_len;
    if (out_pos - out_tmp.data() != static_cast<ssize_t>(len)) {
        ALOGD("Encrypted ciphertext is the wrong size, expected %zu, got %zd", len,
              out_pos - out_tmp.data());
        return false;
    }

    std::copy(out_tmp.data(), out_pos, out);
    EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, kGcmTagLength, tag);

    return true;
}

/*
 * Decrypt 'len' data at 'in' with AES-GCM, using 128-bit or 256-bit key at 'key', 96-bit IV at
 * 'iv', checking 128-bit tag at 'tag' and writing plaintext to 'out'(which may be the same
 * location as 'in').
 */
bool AES_gcm_decrypt(const uint8_t* in, uint8_t* out, size_t len, const uint8_t* key,
                     size_t key_size, const uint8_t* iv, const uint8_t* tag) {

    // There can be 128-bit and 256-bit keys
    const EVP_CIPHER* cipher = getAesCipherForKey(key_size);

    bssl::UniquePtr<EVP_CIPHER_CTX> ctx(EVP_CIPHER_CTX_new());

    EVP_DecryptInit_ex(ctx.get(), cipher, nullptr /* engine */, key, iv);
    EVP_CIPHER_CTX_set_padding(ctx.get(), 0 /* no padding needed with GCM */);
    EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, kGcmTagLength, const_cast<uint8_t*>(tag));

    std::vector<uint8_t> out_tmp(len);
    ArrayEraser out_eraser(out_tmp.data(), len);
    uint8_t* out_pos = out_tmp.data();
    int out_len;

    EVP_DecryptUpdate(ctx.get(), out_pos, &out_len, in, len);
    out_pos += out_len;
    if (!EVP_DecryptFinal_ex(ctx.get(), out_pos, &out_len)) {
        // No error log here; this is expected when trying two different keys to see which one
        // works.  The callers handle the error appropriately.
        return false;
    }
    out_pos += out_len;
    if (out_pos - out_tmp.data() != static_cast<ssize_t>(len)) {
        ALOGE("Encrypted plaintext is the wrong size, expected %zu, got %zd", len,
              out_pos - out_tmp.data());
        return false;
    }

    std::copy(out_tmp.data(), out_pos, out);

    return true;
}

// Copied from system/security/keystore/keymaster_enforcement.cpp.

class EvpMdCtx {
  public:
    EvpMdCtx() { EVP_MD_CTX_init(&ctx_); }
    ~EvpMdCtx() { EVP_MD_CTX_cleanup(&ctx_); }

    EVP_MD_CTX* get() { return &ctx_; }

  private:
    EVP_MD_CTX ctx_;
};

bool CreateKeyId(const uint8_t* key_blob, size_t len, km_id_t* out_id) {
    EvpMdCtx ctx;

    uint8_t hash[EVP_MAX_MD_SIZE];
    unsigned int hash_len;
    if (EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr /* ENGINE */) &&
        EVP_DigestUpdate(ctx.get(), key_blob, len) &&
        EVP_DigestFinal_ex(ctx.get(), hash, &hash_len)) {
        assert(hash_len >= sizeof(*out_id));
        memcpy(out_id, hash, sizeof(*out_id));
        return true;
    }

    return false;
}

// Copied from system/security/keystore/user_state.h

static constexpr size_t SALT_SIZE = 16;

// Copied from system/security/keystore/user_state.cpp.

void PBKDF2(uint8_t* key, size_t key_len, const char* pw, size_t pw_len, const uint8_t* salt) {
    const EVP_MD* digest = EVP_sha256();

    // SHA1 was used prior to increasing the key size
    if (key_len == kAes128KeySizeBytes) {
        digest = EVP_sha1();
    }

    PKCS5_PBKDF2_HMAC(pw, pw_len, salt, SALT_SIZE, 8192, digest, key_len, key);
}

// New code.

bool HKDFExtract(uint8_t* out_key, size_t* out_len, const uint8_t* secret, size_t secret_len,
                 const uint8_t* salt, size_t salt_len) {
    const EVP_MD* digest = EVP_sha256();
    auto result = HKDF_extract(out_key, out_len, digest, secret, secret_len, salt, salt_len);
    return result == 1;
}

bool HKDFExpand(uint8_t* out_key, size_t out_len, const uint8_t* prk, size_t prk_len,
                const uint8_t* info, size_t info_len) {
    const EVP_MD* digest = EVP_sha256();
    auto result = HKDF_expand(out_key, out_len, digest, prk, prk_len, info, info_len);
    return result == 1;
}

int ECDHComputeKey(void* out, size_t out_len, const EC_POINT* pub_key, const EC_KEY* priv_key) {
    return ECDH_compute_key(out, out_len, pub_key, priv_key, nullptr);
}

EC_KEY* ECKEYGenerateKey() {
    EC_KEY* key = EC_KEY_new();
    EC_GROUP* group = EC_GROUP_new_by_curve_name(NID_secp521r1);
    EC_KEY_set_group(key, group);
    auto result = EC_KEY_generate_key(key);
    if (result == 0) {
        EC_GROUP_free(group);
        EC_KEY_free(key);
        return nullptr;
    }
    return key;
}

size_t ECKEYMarshalPrivateKey(const EC_KEY* priv_key, uint8_t* buf, size_t len) {
    CBB cbb;
    size_t out_len;
    if (!CBB_init_fixed(&cbb, buf, len) ||
        !EC_KEY_marshal_private_key(&cbb, priv_key, EC_PKEY_NO_PARAMETERS | EC_PKEY_NO_PUBKEY) ||
        !CBB_finish(&cbb, nullptr, &out_len)) {
        return 0;
    } else {
        return out_len;
    }
}

EC_KEY* ECKEYParsePrivateKey(const uint8_t* buf, size_t len) {
    CBS cbs;
    CBS_init(&cbs, buf, len);
    EC_GROUP* group = EC_GROUP_new_by_curve_name(NID_secp521r1);
    auto result = EC_KEY_parse_private_key(&cbs, group);
    EC_GROUP_free(group);
    if (result != nullptr && CBS_len(&cbs) != 0) {
        EC_KEY_free(result);
        return nullptr;
    }
    return result;
}

size_t ECPOINTPoint2Oct(const EC_POINT* point, uint8_t* buf, size_t len) {
    EC_GROUP* group = EC_GROUP_new_by_curve_name(NID_secp521r1);
    point_conversion_form_t form = POINT_CONVERSION_UNCOMPRESSED;
    auto result = EC_POINT_point2oct(group, point, form, buf, len, nullptr);
    EC_GROUP_free(group);
    return result;
}

EC_POINT* ECPOINTOct2Point(const uint8_t* buf, size_t len) {
    EC_GROUP* group = EC_GROUP_new_by_curve_name(NID_secp521r1);
    EC_POINT* point = EC_POINT_new(group);
    auto result = EC_POINT_oct2point(group, point, buf, len, nullptr);
    EC_GROUP_free(group);
    if (result == 0) {
        EC_POINT_free(point);
        return nullptr;
    }
    return point;
}

int extractSubjectFromCertificate(const uint8_t* cert_buf, size_t cert_len, uint8_t* subject_buf,
                                  size_t subject_buf_len) {
    if (!cert_buf || !subject_buf) {
        ALOGE("extractSubjectFromCertificate: received null pointer");
        return 0;
    }

    const uint8_t* p = cert_buf;
    bssl::UniquePtr<X509> cert(d2i_X509(nullptr /* Allocate X509 struct */, &p, cert_len));
    if (!cert) {
        ALOGE("extractSubjectFromCertificate: failed to parse certificate");
        return 0;
    }

    X509_NAME* subject = X509_get_subject_name(cert.get());
    if (!subject) {
        ALOGE("extractSubjectFromCertificate: failed to retrieve subject name");
        return 0;
    }

    int subject_len = i2d_X509_NAME(subject, nullptr /* Don't copy the data */);
    if (subject_len < 0) {
        ALOGE("extractSubjectFromCertificate: error obtaining encoded subject name length");
        return 0;
    }

    if (subject_len > subject_buf_len) {
        // Return the subject length, negated, so the caller knows how much
        // buffer space is required.
        ALOGI("extractSubjectFromCertificate: needed %d bytes for subject, caller provided %zu",
              subject_len, subject_buf_len);
        return -subject_len;
    }

    // subject_buf has enough space.
    uint8_t* tmp = subject_buf;
    return i2d_X509_NAME(subject, &tmp);
}

namespace {

constexpr const char kSoftwareRootCommonName[] = "Android Keystore Key";
constexpr const uint8_t kDefaultCertSerial[] = {0x01};
constexpr int64_t kUndefinedNotAfterMs = 253402300799000LL;
constexpr int64_t kMaxTimeMs = kUndefinedNotAfterMs;

// KeyMint Algorithm enum values.
constexpr int kAlgRsa = 1;
constexpr int kAlgEc = 3;
constexpr int kAlgAes = 32;
constexpr int kAlgTripleDes = 33;
constexpr int kAlgHmac = 128;

// KeyMint EcCurve enum values.
constexpr int kCurveP224 = 0;
constexpr int kCurveP256 = 1;
constexpr int kCurveP384 = 2;
constexpr int kCurveP521 = 3;
constexpr int kCurve25519 = 4;

// KeyMint KeyFormat enum values.
constexpr int kKeyFormatPkcs8 = 1;
constexpr int kKeyFormatRaw = 3;

void appendDerLength(std::vector<uint8_t>* out, size_t len) {
    if (len < 0x80) {
        out->push_back(static_cast<uint8_t>(len));
        return;
    }
    std::array<uint8_t, sizeof(size_t)> tmp{};
    size_t n = 0;
    size_t v = len;
    while (v > 0) {
        tmp[n++] = static_cast<uint8_t>(v & 0xff);
        v >>= 8;
    }
    out->push_back(static_cast<uint8_t>(0x80 | n));
    while (n > 0) {
        out->push_back(tmp[--n]);
    }
}

bool isSupportedAsymmetricAlgorithm(int algorithm) {
    return algorithm == kAlgRsa || algorithm == kAlgEc;
}

bool isSupportedSymmetricAlgorithm(int algorithm) {
    return algorithm == kAlgAes || algorithm == kAlgTripleDes || algorithm == kAlgHmac;
}

int ecCurveToNid(int ec_curve) {
    switch (ec_curve) {
        case kCurveP224:
            return NID_secp224r1;
        case kCurveP256:
            return NID_X9_62_prime256v1;
        case kCurveP384:
            return NID_secp384r1;
        case kCurveP521:
            return NID_secp521r1;
        default:
            return NID_undef;
    }
}

bool encodePkeyToPkcs8(const EVP_PKEY* pkey, std::vector<uint8_t>* out) {
    if (!pkey || !out) return false;
    CBB cbb;
    uint8_t* der = nullptr;
    size_t der_len = 0;
    if (!CBB_init(&cbb, 0)) return false;
    bool ok = EVP_marshal_private_key(&cbb, pkey) == 1 && CBB_finish(&cbb, &der, &der_len) == 1;
    if (!ok) {
        CBB_cleanup(&cbb);
        OPENSSL_free(der);
        return false;
    }
    out->assign(der, der + der_len);
    OPENSSL_free(der);
    return true;
}

bssl::UniquePtr<EVP_PKEY> loadPkcs8PrivateKey(const uint8_t* data, size_t len) {
    if (!data || len == 0) return nullptr;
    const uint8_t* p = data;
    std::unique_ptr<PKCS8_PRIV_KEY_INFO, decltype(&PKCS8_PRIV_KEY_INFO_free)> p8(
        d2i_PKCS8_PRIV_KEY_INFO(nullptr, &p, static_cast<long>(len)),
        PKCS8_PRIV_KEY_INFO_free);
    if (p8 && p == data + len) {
        return bssl::UniquePtr<EVP_PKEY>(EVP_PKCS82PKEY(p8.get()));
    }
    // Also accept traditional RSA/EC private key encodings for compatibility
    // with legacy software KeyMint blobs exported by sw_keyblob.
    const uint8_t* q = data;
    bssl::UniquePtr<EVP_PKEY> pkey(d2i_AutoPrivateKey(nullptr, &q, static_cast<long>(len)));
    if (!pkey || q != data + len) return nullptr;
    return pkey;
}

bool setSerialNumberFromContent(X509* cert, const uint8_t* content, size_t len) {
    if (!cert || !content || len == 0) return false;
    std::vector<uint8_t> der;
    der.push_back(0x02);  // INTEGER
    appendDerLength(&der, len);
    der.insert(der.end(), content, content + len);
    const uint8_t* p = der.data();
    bssl::UniquePtr<ASN1_INTEGER> serial(
        d2i_ASN1_INTEGER(nullptr, &p, static_cast<long>(der.size())));
    if (!serial || p != der.data() + der.size()) return false;
    return X509_set_serialNumber(cert, serial.get()) == 1;
}

bool setCertTime(ASN1_TIME* out, int64_t time_ms) {
    if (!out) return false;
    // Match the KeyMint TA, which clamps negative dates to the Unix epoch.
    if (time_ms < 0) time_ms = 0;
    if (time_ms > kMaxTimeMs) time_ms = kMaxTimeMs;
    auto time_str = keystore::toTimeString(time_ms);
    if (!time_str) return false;
    return ASN1_TIME_set_string(out, time_str->data()) == 1;
}

bool addKeyUsageExtension(X509* cert, uint32_t bits) {
    bssl::UniquePtr<ASN1_BIT_STRING> key_usage(ASN1_BIT_STRING_new());
    if (!key_usage) return false;
    // KeyUsage bit numbers: 0=digitalSignature, 2=keyEncipherment,
    // 3=dataEncipherment, 4=keyAgreement, 5=keyCertSign.
    for (int bit = 0; bit <= 8; ++bit) {
        if ((bits & (1u << bit)) != 0) {
            if (!ASN1_BIT_STRING_set_bit(key_usage.get(), bit, 1)) return false;
        }
    }
    return X509_add1_ext_i2d(cert, NID_key_usage, key_usage.get(), /*critical=*/1, 0) == 1;
}

bool addBasicConstraintsExtension(X509* cert, bool is_ca) {
    bssl::UniquePtr<BASIC_CONSTRAINTS> bc(BASIC_CONSTRAINTS_new());
    if (!bc) return false;
    bc->ca = is_ca ? 1 : 0;
    bc->pathlen = nullptr;
    return X509_add1_ext_i2d(cert, NID_basic_constraints, bc.get(), /*critical=*/1, 0) == 1;
}

bool addAttestationExtension(X509* cert, const uint8_t* der, size_t len) {
    if (!der || len == 0) return true;
    bssl::UniquePtr<ASN1_OBJECT> oid(OBJ_txt2obj("1.3.6.1.4.1.11129.2.1.17", 1));
    if (!oid) return false;
    bssl::UniquePtr<ASN1_OCTET_STRING> oct(ASN1_OCTET_STRING_new());
    if (!oct || !ASN1_OCTET_STRING_set(oct.get(), der, static_cast<int>(len))) return false;
    bssl::UniquePtr<X509_EXTENSION> ext(
        X509_EXTENSION_create_by_OBJ(nullptr, oid.get(), /*critical=*/0, oct.get()));
    if (!ext) return false;
    return X509_add_ext(cert, ext.get(), -1) == 1;
}

int signatureAlgNidForPkey(EVP_PKEY* pkey) {
    if (!pkey) return NID_undef;
    switch (EVP_PKEY_id(pkey)) {
        case EVP_PKEY_RSA:
            return NID_sha256WithRSAEncryption;
        case EVP_PKEY_EC:
            return NID_ecdsa_with_SHA256;
        case EVP_PKEY_ED25519:
            return NID_ED25519;
        case EVP_PKEY_X25519:
            // KeyMint's cert.rs uses the Ed25519 OID for all Curve25519 keys.
            return NID_ED25519;
        default:
            return NID_undef;
    }
}

bool setCertSignatureAlgo(X509* cert, int nid) {
    if (!cert || nid == NID_undef) return false;
    bssl::UniquePtr<X509_ALGOR> alg(X509_ALGOR_new());
    if (!alg) return false;
    int ptype = V_ASN1_UNDEF;
    if (nid == NID_sha256WithRSAEncryption) {
        ptype = V_ASN1_NULL;
    }
    if (!X509_ALGOR_set0(alg.get(), OBJ_nid2obj(nid), ptype, nullptr)) return false;
    return X509_set1_signature_algo(cert, alg.get()) == 1;
}

bool signTbsWithKey(X509* cert, EVP_PKEY* signer) {
    if (!cert || !signer) return false;
    int nid = signatureAlgNidForPkey(signer);
    if (nid == NID_undef) return false;
    if (!setCertSignatureAlgo(cert, nid)) return false;

    uint8_t* tbs = nullptr;
    int tbs_len = i2d_re_X509_tbs(cert, &tbs);
    if (tbs_len <= 0 || !tbs) {
        OPENSSL_free(tbs);
        return false;
    }
    std::unique_ptr<uint8_t, decltype(&OPENSSL_free)> tbs_guard(tbs, OPENSSL_free);

    bssl::ScopedEVP_MD_CTX ctx;
    const EVP_MD* md = nullptr;
    const int key_type = EVP_PKEY_id(signer);
    if (key_type == EVP_PKEY_RSA || key_type == EVP_PKEY_EC) {
        md = EVP_sha256();
    } else if (key_type != EVP_PKEY_ED25519) {
        return false;
    }
    if (!EVP_DigestSignInit(ctx.get(), nullptr, md, nullptr, signer)) return false;
    size_t sig_len = 0;
    if (!EVP_DigestSign(ctx.get(), nullptr, &sig_len, tbs, static_cast<size_t>(tbs_len))) {
        return false;
    }
    std::vector<uint8_t> sig(sig_len);
    if (!EVP_DigestSign(ctx.get(), sig.data(), &sig_len, tbs, static_cast<size_t>(tbs_len))) {
        return false;
    }
    sig.resize(sig_len);
    return X509_set1_signature_value(cert, sig.data(), sig.size()) == 1;
}

// A self-signed certificate whose signature is intentionally empty (AIDL case 4).
bool setEmptySignature(X509* cert, EVP_PKEY* subject_key) {
    if (!cert || !subject_key) return false;
    int nid = signatureAlgNidForPkey(subject_key);
    if (nid == NID_undef) return false;
    // Re-encode the TBS with the correct signature algorithm before attaching the
    // empty signature so the TBSCertificate's signature field matches.
    if (!setCertSignatureAlgo(cert, nid)) return false;
    uint8_t* tbs = nullptr;
    int tbs_len = i2d_re_X509_tbs(cert, &tbs);
    OPENSSL_free(tbs);
    if (tbs_len <= 0) return false;
    static const uint8_t kEmpty = 0;
    return X509_set1_signature_value(cert, &kEmpty, 0) == 1;
}

EVP_PKEY* getSoftwareRootKey() {
    static bssl::UniquePtr<EVP_PKEY> s_root_key;
    static std::once_flag s_key_once;
    std::call_once(s_key_once, []() {
        bssl::UniquePtr<EC_KEY> ec(EC_KEY_new_by_curve_name(NID_X9_62_prime256v1));
        if (ec && EC_KEY_generate_key(ec.get())) {
            bssl::UniquePtr<EVP_PKEY> pkey(EVP_PKEY_new());
            if (pkey && EVP_PKEY_set1_EC_KEY(pkey.get(), ec.get())) {
                s_root_key = std::move(pkey);
            }
        }
    });
    return s_root_key.get();
}

X509_NAME* makeRootSubjectName() {
    X509_NAME* name = X509_NAME_new();
    if (!name) return nullptr;
    if (!X509_NAME_add_entry_by_txt(
            name, "CN", MBSTRING_ASC,
            reinterpret_cast<const uint8_t*>(kSoftwareRootCommonName), -1, -1, 0)) {
        X509_NAME_free(name);
        return nullptr;
    }
    return name;
}

X509* getSoftwareRootCert() {
    static bssl::UniquePtr<X509> s_root_cert;
    static std::once_flag s_cert_once;
    std::call_once(s_cert_once, []() {
        EVP_PKEY* root_key = getSoftwareRootKey();
        if (!root_key) return;
        bssl::UniquePtr<X509> cert(X509_new());
        if (!cert) return;
        if (X509_set_version(cert.get(), 2) != 1) return;
        if (!setSerialNumberFromContent(cert.get(), kDefaultCertSerial,
                                        sizeof(kDefaultCertSerial))) {
            return;
        }
        const int64_t now_ms = static_cast<int64_t>(time(nullptr)) * 1000;
        if (!setCertTime(X509_getm_notBefore(cert.get()), now_ms - 3600 * 1000LL) ||
            !setCertTime(X509_getm_notAfter(cert.get()), now_ms + 63072000LL * 1000LL)) {
            return;
        }
        if (X509_set_pubkey(cert.get(), root_key) != 1) return;
        bssl::UniquePtr<X509_NAME> name(makeRootSubjectName());
        if (!name) return;
        if (X509_set_subject_name(cert.get(), name.get()) != 1 ||
            X509_set_issuer_name(cert.get(), name.get()) != 1) {
            return;
        }
        // KeyUsage keyCertSign and BasicConstraints CA:TRUE, both critical.
        if (!addKeyUsageExtension(cert.get(), 1u << 5) ||
            !addBasicConstraintsExtension(cert.get(), /*is_ca=*/true)) {
            return;
        }
        if (!signTbsWithKey(cert.get(), root_key)) return;
        s_root_cert = std::move(cert);
    });
    return s_root_cert.get();
}

bool generateRsaKey(int key_size_bits, uint64_t exponent, bssl::UniquePtr<EVP_PKEY>* out) {
    if (key_size_bits <= 0 || exponent < 3 || (exponent & 1) == 0) return false;
    std::array<uint8_t, 8> exp_bytes{};
    for (int i = 0; i < 8; ++i) {
        exp_bytes[7 - i] = static_cast<uint8_t>((exponent >> (8 * i)) & 0xff);
    }
    bssl::UniquePtr<RSA> rsa(RSA_new());
    bssl::UniquePtr<BIGNUM> e(BN_bin2bn(exp_bytes.data(), exp_bytes.size(), nullptr));
    if (!rsa || !e || RSA_generate_key_ex(rsa.get(), key_size_bits, e.get(), nullptr) != 1) {
        return false;
    }
    bssl::UniquePtr<EVP_PKEY> pkey(EVP_PKEY_new());
    if (!pkey || EVP_PKEY_set1_RSA(pkey.get(), rsa.get()) != 1) return false;
    *out = std::move(pkey);
    return true;
}

bool generateEcKey(int ec_curve, bool is_agree_key, bssl::UniquePtr<EVP_PKEY>* out) {
    if (ec_curve == kCurve25519) {
        uint8_t raw[32];
        if (RAND_bytes(raw, sizeof(raw)) != 1) return false;
        int type = is_agree_key ? EVP_PKEY_X25519 : EVP_PKEY_ED25519;
        bssl::UniquePtr<EVP_PKEY> pkey(EVP_PKEY_new_raw_private_key(type, nullptr, raw, sizeof(raw)));
        if (!pkey) return false;
        *out = std::move(pkey);
        return true;
    }
    int nid = ecCurveToNid(ec_curve);
    if (nid == NID_undef) return false;
    bssl::UniquePtr<EC_KEY> ec(EC_KEY_new_by_curve_name(nid));
    if (!ec || EC_KEY_generate_key(ec.get()) != 1) return false;
    bssl::UniquePtr<EVP_PKEY> pkey(EVP_PKEY_new());
    if (!pkey || EVP_PKEY_set1_EC_KEY(pkey.get(), ec.get()) != 1) return false;
    *out = std::move(pkey);
    return true;
}

int writeCertOut(X509* cert, uint8_t* out_buf, size_t out_buf_len) {
    int len = i2d_X509(cert, nullptr);
    if (len <= 0) return 0;
    if (!out_buf || static_cast<size_t>(len) > out_buf_len) return -len;
    uint8_t* p = out_buf;
    if (i2d_X509(cert, &p) != len) return 0;
    return len;
}

}  // namespace

int getSoftwareRootCertDer(uint8_t* out_cert_buf, size_t out_cert_buf_len) {
    if (!out_cert_buf) return 0;
    X509* root_cert = getSoftwareRootCert();
    if (!root_cert) return 0;
    return writeCertOut(root_cert, out_cert_buf, out_cert_buf_len);
}

bool generateSoftwareKeyMaterial(int algorithm, int key_size_bits, uint64_t rsa_public_exponent,
                                 int ec_curve, int is_agree_key, uint8_t* out_key,
                                 size_t out_key_buf_len, size_t* out_key_len,
                                 int* out_key_format) {
    if (!out_key || !out_key_len || !out_key_format) return false;
    *out_key_len = 0;

    if (isSupportedSymmetricAlgorithm(algorithm)) {
        size_t key_bytes = 0;
        if (algorithm == kAlgAes) {
            if (key_size_bits != 128 && key_size_bits != 192 && key_size_bits != 256) return false;
            key_bytes = static_cast<size_t>(key_size_bits) / 8;
        } else if (algorithm == kAlgTripleDes) {
            if (key_size_bits == 168) {
                key_bytes = 24;  // 168 bits / 7 bits per byte
            } else if (key_size_bits == 112) {
                key_bytes = 16;
            } else {
                return false;
            }
        } else {  // HMAC
            if (key_size_bits < 64 || key_size_bits > 2048 || (key_size_bits % 8) != 0) {
                return false;
            }
            key_bytes = static_cast<size_t>(key_size_bits) / 8;
        }
        if (key_bytes > out_key_buf_len) return false;
        if (RAND_bytes(out_key, static_cast<int>(key_bytes)) != 1) return false;
        *out_key_len = key_bytes;
        *out_key_format = kKeyFormatRaw;
        return true;
    }

    if (!isSupportedAsymmetricAlgorithm(algorithm)) return false;

    bssl::UniquePtr<EVP_PKEY> pkey;
    bool ok = false;
    if (algorithm == kAlgRsa) {
        ok = generateRsaKey(key_size_bits, rsa_public_exponent, &pkey);
    } else {
        ok = generateEcKey(ec_curve, is_agree_key != 0, &pkey);
    }
    if (!ok || !pkey) return false;

    std::vector<uint8_t> pkcs8;
    if (!encodePkeyToPkcs8(pkey.get(), &pkcs8)) return false;
    if (pkcs8.size() > out_key_buf_len) return false;
    memcpy(out_key, pkcs8.data(), pkcs8.size());
    *out_key_len = pkcs8.size();
    *out_key_format = kKeyFormatPkcs8;
    return true;
}

int generateSoftwareCertificate(const uint8_t* key_data, size_t key_data_len, int key_format,
                                int algorithm, int /* ec_curve */, int cert_mode,
                                const uint8_t* signer_pkcs8, size_t signer_pkcs8_len,
                                const uint8_t* issuer_subject_der, size_t issuer_subject_len,
                                const uint8_t* serial_content, size_t serial_content_len,
                                const uint8_t* subject_der, size_t subject_der_len,
                                int64_t not_before_ms, int64_t not_after_ms,
                                uint32_t key_usage_bits, int is_ca,
                                const uint8_t* attestation_ext_der, size_t attestation_ext_len,
                                uint8_t* out_cert_buf, size_t out_cert_buf_len) {
    if (!key_data || key_data_len == 0 || key_format != kKeyFormatPkcs8 ||
        !isSupportedAsymmetricAlgorithm(algorithm)) {
        return 0;
    }
    if (cert_mode < SOFTWARE_CERT_ATTESTED_ROOT_CHAIN ||
        cert_mode > SOFTWARE_CERT_EMPTY_SIGNATURE) {
        return 0;
    }

    bssl::UniquePtr<EVP_PKEY> leaf_key = loadPkcs8PrivateKey(key_data, key_data_len);
    if (!leaf_key) {
        ALOGE("generateSoftwareCertificate: failed to parse PKCS#8 key");
        return 0;
    }

    const uint8_t* serial = serial_content;
    size_t serial_len = serial_content_len;
    if (!serial || serial_len == 0) {
        serial = kDefaultCertSerial;
        serial_len = sizeof(kDefaultCertSerial);
    }

    bssl::UniquePtr<X509_NAME> subject_name;
    if (subject_der && subject_der_len > 0) {
        const uint8_t* p = subject_der;
        subject_name.reset(d2i_X509_NAME(nullptr, &p, static_cast<long>(subject_der_len)));
        if (!subject_name || p != subject_der + subject_der_len) {
            ALOGE("generateSoftwareCertificate: invalid subject");
            return 0;
        }
    } else {
        subject_name.reset(makeRootSubjectName());
        if (!subject_name) return 0;
    }

    bssl::UniquePtr<X509> cert(X509_new());
    if (!cert) return 0;
    if (X509_set_version(cert.get(), 2) != 1) return 0;
    if (!setSerialNumberFromContent(cert.get(), serial, serial_len)) return 0;
    if (!setCertTime(X509_getm_notBefore(cert.get()), not_before_ms) ||
        !setCertTime(X509_getm_notAfter(cert.get()), not_after_ms)) {
        return 0;
    }
    if (X509_set_pubkey(cert.get(), leaf_key.get()) != 1) return 0;
    if (X509_set_subject_name(cert.get(), subject_name.get()) != 1) return 0;

    bssl::UniquePtr<EVP_PKEY> external_signer;
    bssl::UniquePtr<X509_NAME> external_issuer;
    const X509* signing_cert = nullptr;
    EVP_PKEY* signing_key = nullptr;

    if (cert_mode == SOFTWARE_CERT_ATTESTED_ROOT_CHAIN ||
        cert_mode == SOFTWARE_CERT_ATTESTED_EXTERNAL_SIGNER) {
        if (!attestation_ext_der || attestation_ext_len == 0) {
            ALOGE("generateSoftwareCertificate: attestation mode without extension");
            return 0;
        }
        if (cert_mode == SOFTWARE_CERT_ATTESTED_ROOT_CHAIN) {
            signing_cert = getSoftwareRootCert();
            signing_key = getSoftwareRootKey();
            if (!signing_cert || !signing_key) return 0;
            if (X509_set_issuer_name(cert.get(), X509_get_subject_name(signing_cert)) != 1) {
                return 0;
            }
        } else {
            if (!signer_pkcs8 || signer_pkcs8_len == 0 ||
                !issuer_subject_der || issuer_subject_len == 0) {
                ALOGE("generateSoftwareCertificate: missing external signer data");
                return 0;
            }
            external_signer = loadPkcs8PrivateKey(signer_pkcs8, signer_pkcs8_len);
            if (!external_signer) {
                ALOGE("generateSoftwareCertificate: failed to parse signer key");
                return 0;
            }
            const uint8_t* p = issuer_subject_der;
            external_issuer.reset(
                d2i_X509_NAME(nullptr, &p, static_cast<long>(issuer_subject_len)));
            if (!external_issuer || p != issuer_subject_der + issuer_subject_len) {
                ALOGE("generateSoftwareCertificate: invalid issuer subject");
                return 0;
            }
            if (X509_set_issuer_name(cert.get(), external_issuer.get()) != 1) return 0;
            signing_key = external_signer.get();
        }
    } else if (cert_mode == SOFTWARE_CERT_SELF_SIGNED) {
        if (X509_set_issuer_name(cert.get(), subject_name.get()) != 1) return 0;
        signing_key = leaf_key.get();
    } else {  // SOFTWARE_CERT_EMPTY_SIGNATURE
        if (X509_set_issuer_name(cert.get(), subject_name.get()) != 1) return 0;
    }

    if (!addKeyUsageExtension(cert.get(), key_usage_bits)) return 0;
    if (is_ca) {
        if (!addBasicConstraintsExtension(cert.get(), /*is_ca=*/true)) return 0;
    }
    if (attestation_ext_der && attestation_ext_len > 0) {
        if (cert_mode != SOFTWARE_CERT_ATTESTED_ROOT_CHAIN &&
            cert_mode != SOFTWARE_CERT_ATTESTED_EXTERNAL_SIGNER) {
            ALOGE("generateSoftwareCertificate: unexpected extension in non-attestation mode");
            return 0;
        }
        if (!addAttestationExtension(cert.get(), attestation_ext_der, attestation_ext_len)) {
            return 0;
        }
    }

    if (cert_mode == SOFTWARE_CERT_EMPTY_SIGNATURE) {
        if (!setEmptySignature(cert.get(), leaf_key.get())) return 0;
    } else {
        if (!signTbsWithKey(cert.get(), signing_key)) return 0;
    }

    return writeCertOut(cert.get(), out_cert_buf, out_cert_buf_len);
}
