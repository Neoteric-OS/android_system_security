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

#ifndef __CRYPTO_H__
#define __CRYPTO_H__

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

extern "C" {
bool hmacSha256(const uint8_t* key, size_t key_size, const uint8_t* msg, size_t msg_size,
                uint8_t* out, size_t out_size);
bool randomBytes(uint8_t* out, size_t len);
bool AES_gcm_encrypt(const uint8_t* in, uint8_t* out, size_t len, const uint8_t* key,
                     size_t key_size, const uint8_t* iv, uint8_t* tag);
bool AES_gcm_decrypt(const uint8_t* in, uint8_t* out, size_t len, const uint8_t* key,
                     size_t key_size, const uint8_t* iv, const uint8_t* tag);

// Copied from system/security/keystore/keymaster_enforcement.h.
typedef uint64_t km_id_t;

bool CreateKeyId(const uint8_t* key_blob, size_t len, km_id_t* out_id);

// The salt parameter must be non-nullptr and point to 16 bytes of data.
void PBKDF2(uint8_t* key, size_t key_len, const char* pw, size_t pw_len, const uint8_t* salt);

#include "openssl/digest.h"
#include "openssl/ec_key.h"

bool HKDFExtract(uint8_t* out_key, size_t* out_len, const uint8_t* secret, size_t secret_len,
                 const uint8_t* salt, size_t salt_len);

bool HKDFExpand(uint8_t* out_key, size_t out_len, const uint8_t* prk, size_t prk_len,
                const uint8_t* info, size_t info_len);

int ECDHComputeKey(void* out, size_t out_len, const EC_POINT* pub_key, const EC_KEY* priv_key);

EC_KEY* ECKEYGenerateKey();

size_t ECKEYMarshalPrivateKey(const EC_KEY* priv_key, uint8_t* buf, size_t len);

EC_KEY* ECKEYParsePrivateKey(const uint8_t* buf, size_t len);

size_t ECPOINTPoint2Oct(const EC_POINT* point, uint8_t* buf, size_t len);

EC_POINT* ECPOINTOct2Point(const uint8_t* buf, size_t len);
}

// Parse a DER-encoded X.509 certificate contained in cert_buf, with length
// cert_len, extract the subject, DER-encode it and write the result to
// subject_buf, which has subject_buf_len capacity.
//
// Because the length of the subject is unknown, and because we'd like to (a) be
// able to handle subjects of any size and (b) avoid parsing the certificate
// twice most of the time, once to discover the length and once to parse it, the
// return value is overloaded.
//
// If the return value > 0 it specifies the number of bytes written into
// subject_buf; the operation was successful.
//
// If the return value == 0, certificate parsing failed unrecoverably.  The
// reason will be logged.
//
// If the return value < 0, the operation failed because the subject size >
// subject_buf_len.  The return value is -(subject_size), where subject_size is
// the size of the extracted DER-encoded subject field.  Call
// extractSubjectFromCertificate again with a sufficiently-large buffer.
int extractSubjectFromCertificate(const uint8_t* cert_buf, size_t cert_len, uint8_t* subject_buf,
                                  size_t subject_buf_len);

// Return DER-encoded software root CA certificate.
// Return value: > 0 (cert length on success), 0 on failure, < 0 if buffer too small (-needed)
int getSoftwareRootCertDer(uint8_t* out_cert_buf, size_t out_cert_buf_len);

// KeyMint Algorithm enum values are passed directly for `algorithm` (RSA=1, EC=3,
// AES=32, TRIPLE_DES=33, HMAC=128). `ec_curve` is the KeyMint EcCurve enum value
// (P_224=0, P_256=1, P_384=2, P_521=3, CURVE_25519=4).  For Curve25519 keys,
// `is_agree_key` selects X25519 when non-zero and Ed25519 otherwise.
//
// Generate software key material matching the requested parameters.  Asymmetric
// keys (including Curve25519) are returned as PKCS#8, symmetric keys as raw
// bytes. `out_key_format` receives the KeyMint KeyFormat value (PKCS8=1, RAW=3)
// of the emitted material.
bool generateSoftwareKeyMaterial(int algorithm, int key_size_bits, uint64_t rsa_public_exponent,
                                 int ec_curve, int is_agree_key, uint8_t* out_key,
                                 size_t out_key_buf_len, size_t* out_key_len,
                                 int* out_key_format);

// Certificate generation modes.
#define SOFTWARE_CERT_ATTESTED_ROOT_CHAIN 0
#define SOFTWARE_CERT_ATTESTED_EXTERNAL_SIGNER 1
#define SOFTWARE_CERT_SELF_SIGNED 2
#define SOFTWARE_CERT_EMPTY_SIGNATURE 3

// Generate a DER-encoded X.509 leaf certificate for an asymmetric software key.
//
// key_data/key_data_len must contain PKCS#8 material.  signer_pkcs8 and
// issuer_subject_der are only used for SOFTWARE_CERT_ATTESTED_EXTERNAL_SIGNER.
// serial_content is the contents octets of an ASN.1 INTEGER (Tag::CERTIFICATE_SERIAL
// is BIGNUM/two's-complement content); it defaults to 1 if null/empty when
// passed as null.  subject_der is the DER-encoded X.509 Name. key_usage_bits is
// a bitmask using KeyUsage bit numbers (0=digitalSignature, 2=keyEncipherment,
// 3=dataEncipherment, 4=keyAgreement, 5=keyCertSign).  attestation_ext is the
// DER-encoded KeyDescription SEQUENCE (without the extension OID wrapper), or
// null/empty when no attestation extension is wanted.
//
// Return value: > 0 (cert length on success), 0 on failure, < 0 if `out_cert_buf`
// is null or too small, with -needed as the required size.
int generateSoftwareCertificate(const uint8_t* key_data, size_t key_data_len, int key_format,
                                int algorithm, int ec_curve, int cert_mode,
                                const uint8_t* signer_pkcs8, size_t signer_pkcs8_len,
                                const uint8_t* issuer_subject_der, size_t issuer_subject_len,
                                const uint8_t* serial_content, size_t serial_content_len,
                                const uint8_t* subject_der, size_t subject_der_len,
                                int64_t not_before_ms, int64_t not_after_ms,
                                uint32_t key_usage_bits, int is_ca,
                                const uint8_t* attestation_ext_der, size_t attestation_ext_len,
                                uint8_t* out_cert_buf, size_t out_cert_buf_len);

#endif  //  __CRYPTO_H__
