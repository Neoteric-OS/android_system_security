// SPDX-FileCopyrightText: 2026 kenway214
// SPDX-License-Identifier: Apache-2.0

//! Software-backed key generation for KeyMint features that the TEE cannot
//! provide.  Generated keys are imported into the software KeyMint device and
//! tagged with an internal marker so every later operation is routed there,
//! while the rest of Keystore continues to see a TEE-backed key.

use crate::error::map_km_error;
use crate::globals::{get_keymint_device, ENCODED_MODULE_INFO};
use crate::km_compat::{unwrap_keyblob, KeyBlob as CompatKeyBlob};
use crate::utils::AppUid;
use crate::sw_keyblob;
use android_hardware_security_keymint::aidl::android::hardware::security::keymint::{
    Algorithm::Algorithm, Certificate::Certificate, EcCurve::EcCurve,
    KeyCharacteristics::KeyCharacteristics, KeyCreationResult::KeyCreationResult,
    KeyFormat::KeyFormat, KeyOrigin::KeyOrigin, KeyParameter::KeyParameter,
    KeyParameterValue::KeyParameterValue, KeyPurpose::KeyPurpose,
    SecurityLevel::SecurityLevel, Tag::Tag,
};
use anyhow::{anyhow, Context, Result};
use bssl_crypto::digest;
use keystore2_crypto::{
    generate_software_certificate, generate_software_key_material, hmac_sha256,
    software_root_cert_der, SoftwareCertMode, SOFTWARE_KEY_FORMAT_PKCS8,
};
use log::{info, warn};

const BLOB_MARKER: &[u8] = b"KMCPTkey\x00";
// Name ::= SEQUENCE { RDNSequence }, CN=Android Keystore Key
const DEFAULT_CERT_SUBJECT_DER: &[u8] = &[
    0x30, 0x1f, 0x31, 0x1d, 0x30, 0x1b, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x14, 0x41, 0x6e, 0x64,
    0x72, 0x6f, 0x69, 0x64, 0x20, 0x4b, 0x65, 0x79, 0x73, 0x74, 0x6f, 0x72, 0x65, 0x20, 0x4b, 0x65,
    0x79,
];
const UNDEFINED_NOT_AFTER_MS: i64 = 253402300799000;
const MAX_ATTESTATION_CHALLENGE_LEN: usize = 128;
// Same deterministic HBK used by the Android reference software KeyMint.
const SOFTWARE_UNIQUE_ID_HBK: &[u8] = b"MustBeRandomBits";

pub(crate) fn is_simulated_blob(blob: &[u8]) -> bool {
    blob.starts_with(BLOB_MARKER)
}

pub(crate) fn strip_simulated_blob(blob: &[u8]) -> &[u8] {
    if blob.starts_with(BLOB_MARKER) {
        &blob[BLOB_MARKER.len()..]
    } else {
        blob
    }
}

pub(crate) fn wrap_simulated_blob(blob: &[u8]) -> Vec<u8> {
    let mut marked = Vec::with_capacity(BLOB_MARKER.len() + blob.len());
    marked.extend_from_slice(BLOB_MARKER);
    marked.extend_from_slice(blob);
    marked
}

/// Wrap a KeyCreationResult produced directly by the software KeyMint so that
/// it can be stored as a TEE-backed key and routed back to software later.
pub(crate) fn wrap_soft_creation_result(mut result: KeyCreationResult) -> KeyCreationResult {
    for c in &mut result.keyCharacteristics {
        if c.securityLevel == SecurityLevel::SOFTWARE {
            c.securityLevel = SecurityLevel::TRUSTED_ENVIRONMENT;
        }
    }
    result.keyBlob = wrap_simulated_blob(&result.keyBlob);
    result
}

/// Private key + issuer subject of a software-generated attestation key.
pub(crate) struct SoftwareAttestationSigner {
    pub(crate) key_pkcs8: Vec<u8>,
    pub(crate) issuer_subject: Vec<u8>,
}

/// Try to extract a signing key from a software-backed attestation key blob.
/// Hardware-backed blobs (and blobs in formats we cannot export) return None.
pub(crate) fn export_software_attestation_signer(
    blob: &[u8],
    issuer_subject: &[u8],
) -> Option<SoftwareAttestationSigner> {
    let inner = strip_simulated_blob(blob);
    let unwrapped;
    let inner = match unwrap_keyblob(inner) {
        CompatKeyBlob::Wrapped(inner) => {
            unwrapped = inner.to_vec();
            unwrapped.as_slice()
        }
        CompatKeyBlob::Raw(_) => inner,
    };
    let (format, key_material, chars) = sw_keyblob::export_key(inner, &[]).ok()?;
    if format != KeyFormat::PKCS8 {
        return None;
    }
    let is_attest_key = chars.iter().any(|p| {
        p.tag == Tag::PURPOSE
            && matches!(p.value, KeyParameterValue::KeyPurpose(KeyPurpose::ATTEST_KEY))
    });
    if !is_attest_key || key_material.is_empty() || issuer_subject.is_empty() {
        return None;
    }
    Some(SoftwareAttestationSigner {
        key_pkcs8: key_material,
        issuer_subject: issuer_subject.to_vec(),
    })
}

fn raw_tag_number(tag: Tag) -> u32 {
    (tag.0 as u32) & 0x0fff_ffff
}

fn der_length(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
        return;
    }
    let mut tmp = [0u8; std::mem::size_of::<usize>()];
    let mut n = 0;
    let mut v = len;
    while v > 0 {
        tmp[n] = (v & 0xff) as u8;
        n += 1;
        v >>= 8;
    }
    out.push(0x80 | n as u8);
    while n > 0 {
        n -= 1;
        out.push(tmp[n]);
    }
}

fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 5 + value.len());
    out.push(tag);
    der_length(&mut out, value.len());
    out.extend_from_slice(value);
    out
}

fn der_sequence(value: &[u8]) -> Vec<u8> {
    der_tlv(0x30, value)
}

fn der_octet_string(value: &[u8]) -> Vec<u8> {
    der_tlv(0x04, value)
}

fn der_integer_i64(v: i64) -> Vec<u8> {
    let bytes = v.to_be_bytes();
    let mut idx = 0;
    while idx + 1 < bytes.len() {
        let b = bytes[idx];
        let next = bytes[idx + 1];
        if (b == 0x00 && (next & 0x80) == 0) || (b == 0xff && (next & 0x80) != 0) {
            idx += 1;
        } else {
            break;
        }
    }
    der_tlv(0x02, &bytes[idx..])
}

fn der_integer_u64(v: u64) -> Vec<u8> {
    let bytes = v.to_be_bytes();
    let mut idx = 0;
    while idx + 1 < bytes.len() && bytes[idx] == 0 {
        idx += 1;
    }
    let mut content = bytes[idx..].to_vec();
    if content[0] & 0x80 != 0 {
        content.insert(0, 0);
    }
    der_tlv(0x02, &content)
}

fn der_enumerated(v: u32) -> Vec<u8> {
    let bytes = v.to_be_bytes();
    let mut idx = 0;
    while idx + 1 < bytes.len() && bytes[idx] == 0 {
        idx += 1;
    }
    let content = &bytes[idx..];
    if content[0] & 0x80 != 0 {
        let mut with_zero = vec![0u8];
        with_zero.extend_from_slice(content);
        der_tlv(0x0a, &with_zero)
    } else {
        der_tlv(0x0a, content)
    }
}

fn der_set_of_integers(mut values: Vec<i64>) -> Vec<u8> {
    values.sort_unstable();
    values.dedup();
    let mut content = Vec::new();
    for v in values {
        content.extend_from_slice(&der_integer_i64(v));
    }
    der_tlv(0x31, &content)
}

fn explicit_context(raw_tag: u32, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    if raw_tag < 31 {
        out.push(0xA0 | raw_tag as u8);
    } else if raw_tag < 0x80 {
        out.push(0xBF);
        out.push(raw_tag as u8);
    } else {
        out.push(0xBF);
        out.push(((raw_tag >> 7) as u8) | 0x80);
        out.push((raw_tag & 0x7f) as u8);
    }
    der_length(&mut out, content.len());
    out.extend_from_slice(content);
    out
}

fn explicit_integer(raw_tag: u32, value: Vec<u8>) -> Vec<u8> {
    explicit_context(raw_tag, &value)
}

fn explicit_null(raw_tag: u32) -> Vec<u8> {
    explicit_context(raw_tag, &[0x05, 0x00])
}

fn explicit_octet_string(raw_tag: u32, value: &[u8]) -> Vec<u8> {
    explicit_context(raw_tag, &der_octet_string(value))
}

fn param_int(params: &[KeyParameter], tag: Tag) -> Option<i32> {
    params.iter().find_map(|p| {
        if p.tag == tag {
            match &p.value {
                KeyParameterValue::Integer(v) => Some(*v),
                _ => None,
            }
        } else {
            None
        }
    })
}

fn param_long(params: &[KeyParameter], tag: Tag) -> Option<i64> {
    params.iter().find_map(|p| {
        if p.tag == tag {
            match &p.value {
                KeyParameterValue::LongInteger(v) => Some(*v),
                _ => None,
            }
        } else {
            None
        }
    })
}

fn param_date(params: &[KeyParameter], tag: Tag) -> Option<i64> {
    params.iter().find_map(|p| {
        if p.tag == tag {
            match &p.value {
                KeyParameterValue::DateTime(v) => Some(*v),
                _ => None,
            }
        } else {
            None
        }
    })
}

fn param_blob(params: &[KeyParameter], tag: Tag) -> Option<&[u8]> {
    params.iter().find_map(|p| {
        if p.tag == tag {
            match &p.value {
                KeyParameterValue::Blob(v) => Some(v.as_slice()),
                _ => None,
            }
        } else {
            None
        }
    })
}

fn param_bool_present(params: &[KeyParameter], tag: Tag) -> bool {
    params.iter().any(|p| {
        p.tag == tag
            && match &p.value {
                KeyParameterValue::BoolValue(v) => *v,
                _ => true,
            }
    })
}

fn get_algorithm(params: &[KeyParameter]) -> Result<Algorithm> {
    params
        .iter()
        .find_map(|p| {
            if p.tag == Tag::ALGORITHM {
                if let KeyParameterValue::Algorithm(a) = &p.value {
                    return Some(*a);
                }
            }
            None
        })
        .ok_or_else(|| anyhow!("No Algorithm parameter specified"))
}

fn get_ec_curve(params: &[KeyParameter]) -> Option<EcCurve> {
    params.iter().find_map(|p| {
        if p.tag == Tag::EC_CURVE {
            if let KeyParameterValue::EcCurve(c) = &p.value {
                return Some(*c);
            }
        }
        None
    })
}

fn get_purposes(params: &[KeyParameter]) -> Vec<KeyPurpose> {
    params
        .iter()
        .filter_map(|p| {
            if p.tag == Tag::PURPOSE {
                if let KeyParameterValue::KeyPurpose(purpose) = &p.value {
                    return Some(*purpose);
                }
            }
            None
        })
        .collect()
}

fn is_keymint_enforced(tag: Tag) -> bool {
    matches!(
        tag,
        Tag::USER_SECURE_ID
            | Tag::ALGORITHM
            | Tag::EC_CURVE
            | Tag::ML_DSA_VARIANT
            | Tag::USER_AUTH_TYPE
            | Tag::ORIGIN
            | Tag::PURPOSE
            | Tag::BLOCK_MODE
            | Tag::DIGEST
            | Tag::PADDING
            | Tag::RSA_OAEP_MGF_DIGEST
            | Tag::KEY_SIZE
            | Tag::MIN_MAC_LENGTH
            | Tag::MAX_USES_PER_BOOT
            | Tag::AUTH_TIMEOUT
            | Tag::OS_VERSION
            | Tag::OS_PATCHLEVEL
            | Tag::VENDOR_PATCHLEVEL
            | Tag::BOOT_PATCHLEVEL
            | Tag::RSA_PUBLIC_EXPONENT
            | Tag::CALLER_NONCE
            | Tag::BOOTLOADER_ONLY
            | Tag::ROLLBACK_RESISTANCE
            | Tag::EARLY_BOOT_ONLY
            | Tag::NO_AUTH_REQUIRED
            | Tag::TRUSTED_USER_PRESENCE_REQUIRED
            | Tag::TRUSTED_CONFIRMATION_REQUIRED
            | Tag::STORAGE_KEY
    )
}

fn is_keystore_enforced(tag: Tag) -> bool {
    matches!(
        tag,
        Tag::ACTIVE_DATETIME
            | Tag::ORIGINATION_EXPIRE_DATETIME
            | Tag::USAGE_EXPIRE_DATETIME
            | Tag::USER_ID
            | Tag::ALLOW_WHILE_ON_BODY
            | Tag::CREATION_DATETIME
            | Tag::MAX_BOOT_LEVEL
            | Tag::UNLOCKED_DEVICE_REQUIRED
    )
}

fn is_non_characteristic(tag: Tag) -> bool {
    matches!(
        tag,
        Tag::INCLUDE_UNIQUE_ID
            | Tag::ROOT_OF_TRUST
            | Tag::UNIQUE_ID
            | Tag::ATTESTATION_CHALLENGE
            | Tag::ATTESTATION_APPLICATION_ID
            | Tag::ATTESTATION_ID_BRAND
            | Tag::ATTESTATION_ID_DEVICE
            | Tag::ATTESTATION_ID_PRODUCT
            | Tag::ATTESTATION_ID_SERIAL
            | Tag::ATTESTATION_ID_IMEI
            | Tag::ATTESTATION_ID_SECOND_IMEI
            | Tag::ATTESTATION_ID_MEID
            | Tag::ATTESTATION_ID_MANUFACTURER
            | Tag::ATTESTATION_ID_MODEL
            | Tag::DEVICE_UNIQUE_ATTESTATION
            | Tag::NONCE
            | Tag::MAC_LENGTH
            | Tag::RESET_SINCE_ID_ROTATION
            | Tag::CERTIFICATE_SERIAL
            | Tag::CERTIFICATE_SUBJECT
            | Tag::CERTIFICATE_NOT_BEFORE
            | Tag::CERTIFICATE_NOT_AFTER
            | Tag::MODULE_HASH
            | Tag::APPLICATION_ID
            | Tag::APPLICATION_DATA
            | Tag::ASSOCIATED_DATA
            | Tag::CONFIRMATION_TOKEN
    )
}

fn tag_number_for_sort(tag: Tag) -> u32 {
    raw_tag_number(tag)
}

fn find_soft_value(
    soft_result: &KeyCreationResult,
    tag: Tag,
) -> Option<&KeyParameterValue> {
    soft_result
        .keyCharacteristics
        .iter()
        .flat_map(|c| c.authorizations.iter())
        .find_map(|p| if p.tag == tag { Some(&p.value) } else { None })
}

fn soft_int(soft_result: &KeyCreationResult, tag: Tag) -> Option<i32> {
    match find_soft_value(soft_result, tag)? {
        KeyParameterValue::Integer(v) => Some(*v),
        _ => None,
    }
}

fn soft_param(soft_result: &KeyCreationResult, tag: Tag) -> Option<KeyParameter> {
    soft_result
        .keyCharacteristics
        .iter()
        .flat_map(|c| c.authorizations.iter())
        .find(|p| p.tag == tag)
        .cloned()
}

fn build_characteristics(
    creation_params: &[KeyParameter],
    soft_result: &KeyCreationResult,
) -> (Vec<KeyParameter>, Vec<KeyParameter>) {
    let mut tee: Vec<KeyParameter> = Vec::new();
    let mut keystore: Vec<KeyParameter> = Vec::new();

    let os_version = soft_int(soft_result, Tag::OS_VERSION).unwrap_or(0);
    let os_patchlevel = soft_int(soft_result, Tag::OS_PATCHLEVEL).unwrap_or(0);
    let vendor_patchlevel = soft_int(soft_result, Tag::VENDOR_PATCHLEVEL).unwrap_or(0);
    let boot_patchlevel =
        soft_int(soft_result, Tag::BOOT_PATCHLEVEL).unwrap_or_else(|| os_patchlevel * 100 + 1);

    for p in creation_params {
        if is_non_characteristic(p.tag) {
            continue;
        }
        if matches!(
            p.tag,
            Tag::ORIGIN
                | Tag::OS_VERSION
                | Tag::OS_PATCHLEVEL
                | Tag::VENDOR_PATCHLEVEL
                | Tag::BOOT_PATCHLEVEL
        ) {
            continue;
        }
        if is_keystore_enforced(p.tag) {
            keystore.push(p.clone());
        } else if p.tag == Tag::USAGE_COUNT_LIMIT {
            match &p.value {
                KeyParameterValue::Integer(v) if *v == 1 => tee.push(p.clone()),
                _ => keystore.push(p.clone()),
            }
        } else if is_keymint_enforced(p.tag) {
            tee.push(p.clone());
        }
    }

    // Include deduced parameters such as KEY_SIZE / EC_CURVE / RSA exponent if the
    // caller's request did not already contain them.
    for tag in [Tag::ALGORITHM, Tag::KEY_SIZE, Tag::EC_CURVE, Tag::RSA_PUBLIC_EXPONENT] {
        if !tee.iter().any(|p| p.tag == tag) {
            if let Some(p) = soft_param(soft_result, tag) {
                tee.push(p);
            }
        }
    }

    tee.push(KeyParameter {
        tag: Tag::ORIGIN,
        value: KeyParameterValue::Origin(KeyOrigin::GENERATED),
    });
    tee.push(KeyParameter { tag: Tag::OS_VERSION, value: KeyParameterValue::Integer(os_version) });
    tee.push(KeyParameter {
        tag: Tag::OS_PATCHLEVEL,
        value: KeyParameterValue::Integer(os_patchlevel),
    });
    tee.push(KeyParameter {
        tag: Tag::VENDOR_PATCHLEVEL,
        value: KeyParameterValue::Integer(vendor_patchlevel),
    });
    tee.push(KeyParameter {
        tag: Tag::BOOT_PATCHLEVEL,
        value: KeyParameterValue::Integer(boot_patchlevel),
    });

    tee.sort_by_key(|p| tag_number_for_sort(p.tag));
    keystore.sort_by_key(|p| tag_number_for_sort(p.tag));
    (tee, keystore)
}

fn build_soft_import_params(creation_params: &[KeyParameter]) -> Vec<KeyParameter> {
    creation_params
        .iter()
        .filter(|p| {
            !matches!(
                p.tag,
                Tag::ATTESTATION_CHALLENGE
                    | Tag::ATTESTATION_APPLICATION_ID
                    | Tag::ATTESTATION_ID_BRAND
                    | Tag::ATTESTATION_ID_DEVICE
                    | Tag::ATTESTATION_ID_PRODUCT
                    | Tag::ATTESTATION_ID_SERIAL
                    | Tag::ATTESTATION_ID_IMEI
                    | Tag::ATTESTATION_ID_SECOND_IMEI
                    | Tag::ATTESTATION_ID_MEID
                    | Tag::ATTESTATION_ID_MANUFACTURER
                    | Tag::ATTESTATION_ID_MODEL
                    | Tag::INCLUDE_UNIQUE_ID
                    | Tag::RESET_SINCE_ID_ROTATION
                    | Tag::MODULE_HASH
                    | Tag::UNIQUE_ID
                    | Tag::APPLICATION_ID
                    | Tag::APPLICATION_DATA
                    // Soft KeyMint rejects rollback resistance without secure
                    // hardware storage and device-unique attestation. Keep these
                    // in the synthesized characteristics/extension, but do not
                    // ask the software implementation to ingest them.
                    | Tag::ROLLBACK_RESISTANCE
                    | Tag::DEVICE_UNIQUE_ATTESTATION
                    | Tag::ALLOW_WHILE_ON_BODY
            )
        })
        .cloned()
        .collect()
}

// ---- DER encoding of the KeyDescription attestation extension -----------------

fn get_set_values(params: &[KeyParameter], tag: Tag, value_of: impl Fn(&KeyParameterValue) -> Option<i64>) -> Vec<i64> {
    params
        .iter()
        .filter(|p| p.tag == tag)
        .filter_map(|p| value_of(&p.value))
        .collect()
}

fn auth_list_field_singular_integer(
    out: &mut Vec<u8>,
    raw_tag: u32,
    params: &[KeyParameter],
    tag: Tag,
    value_of: impl Fn(&KeyParameterValue) -> Option<i64>,
) {
    if let Some(v) = params.iter().find(|p| p.tag == tag).and_then(|p| value_of(&p.value)) {
        out.extend_from_slice(&explicit_integer(raw_tag, der_integer_i64(v)));
    }
}

fn auth_list_field_null(out: &mut Vec<u8>, raw_tag: u32, params: &[KeyParameter], tag: Tag) {
    if params.iter().any(|p| p.tag == tag) {
        out.extend_from_slice(&explicit_null(raw_tag));
    }
}

fn auth_list_field_octet(
    out: &mut Vec<u8>,
    raw_tag: u32,
    value: Option<&[u8]>,
) {
    if let Some(v) = value {
        out.extend_from_slice(&explicit_octet_string(raw_tag, v));
    }
}

fn encode_authorization_list(
    params: &[KeyParameter],
    ids_params: Option<&[KeyParameter]>,
    app_id: Option<&[u8]>,
    module_hash: Option<&[u8]>,
    include_root_of_trust: bool,
) -> Vec<u8> {
    let mut content = Vec::new();

    // purpose [1] EXPLICIT SET OF INTEGER
    let purposes = get_set_values(params, Tag::PURPOSE, |v| match v {
        KeyParameterValue::KeyPurpose(p) => Some(p.0 as i64),
        _ => None,
    });
    if !purposes.is_empty() {
        content.extend_from_slice(&explicit_context(1, &der_set_of_integers(purposes)));
    }
    // algorithm [2] EXPLICIT INTEGER
    auth_list_field_singular_integer(&mut content, 2, params, Tag::ALGORITHM, |v| match v {
        KeyParameterValue::Algorithm(a) => Some(a.0 as i64),
        _ => None,
    });
    // keySize [3] EXPLICIT INTEGER
    auth_list_field_singular_integer(&mut content, 3, params, Tag::KEY_SIZE, |v| match v {
        KeyParameterValue::Integer(k) => Some(*k as i64),
        _ => None,
    });
    // blockMode [4] EXPLICIT SET OF INTEGER
    let block_modes = get_set_values(params, Tag::BLOCK_MODE, |v| match v {
        KeyParameterValue::BlockMode(m) => Some(m.0 as i64),
        _ => None,
    });
    if !block_modes.is_empty() {
        content.extend_from_slice(&explicit_context(4, &der_set_of_integers(block_modes)));
    }
    // digest [5] EXPLICIT SET OF INTEGER
    let digests = get_set_values(params, Tag::DIGEST, |v| match v {
        KeyParameterValue::Digest(d) => Some(d.0 as i64),
        _ => None,
    });
    if !digests.is_empty() {
        content.extend_from_slice(&explicit_context(5, &der_set_of_integers(digests)));
    }
    // padding [6] EXPLICIT SET OF INTEGER
    let paddings = get_set_values(params, Tag::PADDING, |v| match v {
        KeyParameterValue::PaddingMode(p) => Some(p.0 as i64),
        _ => None,
    });
    if !paddings.is_empty() {
        content.extend_from_slice(&explicit_context(6, &der_set_of_integers(paddings)));
    }
    // callerNonce [7] EXPLICIT NULL
    auth_list_field_null(&mut content, 7, params, Tag::CALLER_NONCE);
    // minMacLength [8] EXPLICIT INTEGER
    auth_list_field_singular_integer(&mut content, 8, params, Tag::MIN_MAC_LENGTH, |v| match v {
        KeyParameterValue::Integer(k) => Some(*k as i64),
        _ => None,
    });
    // ecCurve [10] EXPLICIT INTEGER
    auth_list_field_singular_integer(&mut content, 10, params, Tag::EC_CURVE, |v| match v {
        KeyParameterValue::EcCurve(c) => Some(c.0 as i64),
        _ => None,
    });
    // mlDsaVariant [11] EXPLICIT INTEGER
    auth_list_field_singular_integer(&mut content, 11, params, Tag::ML_DSA_VARIANT, |v| match v {
        KeyParameterValue::MlDsaVariant(c) => Some(c.0 as i64),
        _ => None,
    });
    // rsaPublicExponent [200] EXPLICIT INTEGER
    if let Some(v) = params.iter().find(|p| p.tag == Tag::RSA_PUBLIC_EXPONENT).and_then(|p| {
        match &p.value {
            KeyParameterValue::LongInteger(v) => Some(*v as u64),
            _ => None,
        }
    }) {
        content.extend_from_slice(&explicit_context(200, &der_integer_u64(v)));
    }
    // mgfDigest [203] EXPLICIT SET OF INTEGER
    let mgf_digests = get_set_values(params, Tag::RSA_OAEP_MGF_DIGEST, |v| match v {
        KeyParameterValue::Digest(d) => Some(d.0 as i64),
        _ => None,
    });
    if !mgf_digests.is_empty() {
        content.extend_from_slice(&explicit_context(203, &der_set_of_integers(mgf_digests)));
    }
    // rollbackResistance [303] EXPLICIT NULL
    auth_list_field_null(&mut content, 303, params, Tag::ROLLBACK_RESISTANCE);
    // earlyBootOnly [305] EXPLICIT NULL
    auth_list_field_null(&mut content, 305, params, Tag::EARLY_BOOT_ONLY);
    // activeDateTime [400] EXPLICIT INTEGER
    auth_list_field_singular_integer(&mut content, 400, params, Tag::ACTIVE_DATETIME, |v| match v {
        KeyParameterValue::DateTime(d) => Some(*d),
        _ => None,
    });
    // originationExpireDateTime [401]
    auth_list_field_singular_integer(
        &mut content,
        401,
        params,
        Tag::ORIGINATION_EXPIRE_DATETIME,
        |v| match v {
            KeyParameterValue::DateTime(d) => Some(*d),
            _ => None,
        },
    );
    // usageExpireDateTime [402]
    auth_list_field_singular_integer(
        &mut content,
        402,
        params,
        Tag::USAGE_EXPIRE_DATETIME,
        |v| match v {
            KeyParameterValue::DateTime(d) => Some(*d),
            _ => None,
        },
    );
    // usageCountLimit [405]
    auth_list_field_singular_integer(
        &mut content,
        405,
        params,
        Tag::USAGE_COUNT_LIMIT,
        |v| match v {
            KeyParameterValue::Integer(d) => Some(*d as i64),
            _ => None,
        },
    );
    // userSecureId [502] intentionally omitted in certificates.
    // noAuthRequired [503]
    auth_list_field_null(&mut content, 503, params, Tag::NO_AUTH_REQUIRED);
    // userAuthType [504]
    auth_list_field_singular_integer(&mut content, 504, params, Tag::USER_AUTH_TYPE, |v| match v {
        KeyParameterValue::HardwareAuthenticatorType(t) => Some(t.0 as i64),
        _ => None,
    });
    // authTimeout [505]
    auth_list_field_singular_integer(&mut content, 505, params, Tag::AUTH_TIMEOUT, |v| match v {
        KeyParameterValue::Integer(t) => Some(*t as i64),
        _ => None,
    });
    // allowWhileOnBody [506]
    auth_list_field_null(&mut content, 506, params, Tag::ALLOW_WHILE_ON_BODY);
    // trustedUserPresenceRequired [507]
    auth_list_field_null(&mut content, 507, params, Tag::TRUSTED_USER_PRESENCE_REQUIRED);
    // trustedConfirmationRequired [508]
    auth_list_field_null(&mut content, 508, params, Tag::TRUSTED_CONFIRMATION_REQUIRED);
    // unlockedDeviceRequired [509]
    auth_list_field_null(&mut content, 509, params, Tag::UNLOCKED_DEVICE_REQUIRED);
    // creationDateTime [701]
    auth_list_field_singular_integer(
        &mut content,
        701,
        params,
        Tag::CREATION_DATETIME,
        |v| match v {
            KeyParameterValue::DateTime(d) => Some(*d),
            _ => None,
        },
    );
    // origin [702]
    auth_list_field_singular_integer(&mut content, 702, params, Tag::ORIGIN, |v| match v {
        KeyParameterValue::Origin(o) => Some(o.0 as i64),
        _ => None,
    });
    // rootOfTrust [704]
    if include_root_of_trust {
        let zeros = [0u8; 32];
        let mut rot = Vec::new();
        rot.extend_from_slice(&der_octet_string(&zeros)); // verifiedBootKey
        rot.extend_from_slice(&[0x01, 0x01, 0x00]); // deviceLocked = false
        rot.extend_from_slice(&[0x0a, 0x01, 0x02]); // verifiedBootState = Unverified
        rot.extend_from_slice(&der_octet_string(&zeros)); // verifiedBootHash
        content.extend_from_slice(&explicit_context(704, &der_sequence(&rot)));
    }
    // osVersion [705]
    auth_list_field_singular_integer(&mut content, 705, params, Tag::OS_VERSION, |v| match v {
        KeyParameterValue::Integer(v) => Some(*v as i64),
        _ => None,
    });
    // osPatchLevel [706]
    auth_list_field_singular_integer(&mut content, 706, params, Tag::OS_PATCHLEVEL, |v| match v {
        KeyParameterValue::Integer(v) => Some(*v as i64),
        _ => None,
    });
    // attestationApplicationId [709]
    auth_list_field_octet(&mut content, 709, app_id);
    // attestation IDs [710..717, 723]
    if let Some(id_params) = ids_params {
        auth_list_field_octet(&mut content, 710, param_blob(id_params, Tag::ATTESTATION_ID_BRAND));
        auth_list_field_octet(&mut content, 711, param_blob(id_params, Tag::ATTESTATION_ID_DEVICE));
        auth_list_field_octet(&mut content, 712, param_blob(id_params, Tag::ATTESTATION_ID_PRODUCT));
        auth_list_field_octet(&mut content, 713, param_blob(id_params, Tag::ATTESTATION_ID_SERIAL));
        auth_list_field_octet(&mut content, 714, param_blob(id_params, Tag::ATTESTATION_ID_IMEI));
        auth_list_field_octet(&mut content, 715, param_blob(id_params, Tag::ATTESTATION_ID_MEID));
        auth_list_field_octet(
            &mut content,
            716,
            param_blob(id_params, Tag::ATTESTATION_ID_MANUFACTURER),
        );
        auth_list_field_octet(&mut content, 717, param_blob(id_params, Tag::ATTESTATION_ID_MODEL));
    }
    // vendorPatchLevel [718]
    auth_list_field_singular_integer(
        &mut content,
        718,
        params,
        Tag::VENDOR_PATCHLEVEL,
        |v| match v {
            KeyParameterValue::Integer(v) => Some(*v as i64),
            _ => None,
        },
    );
    // bootPatchLevel [719]
    auth_list_field_singular_integer(
        &mut content,
        719,
        params,
        Tag::BOOT_PATCHLEVEL,
        |v| match v {
            KeyParameterValue::Integer(v) => Some(*v as i64),
            _ => None,
        },
    );
    // attestationIdSecondImei [723]
    if let Some(id_params) = ids_params {
        auth_list_field_octet(
            &mut content,
            723,
            param_blob(id_params, Tag::ATTESTATION_ID_SECOND_IMEI),
        );
    }
    // moduleHash [724]
    if let Some(hash) = module_hash {
        content.extend_from_slice(&explicit_octet_string(724, hash));
    }

    der_sequence(&content)
}

fn compute_unique_id(creation_params: &[KeyParameter], app_id: &[u8]) -> Result<Vec<u8>> {
    if !param_bool_present(creation_params, Tag::INCLUDE_UNIQUE_ID) {
        return Ok(Vec::new());
    }
    let creation_datetime = param_date(creation_params, Tag::CREATION_DATETIME)
        .ok_or_else(|| anyhow!("Missing CreationDatetime for unique id"))?;
    let rounded = creation_datetime / 2_592_000_000i64;
    let mut input = Vec::with_capacity(8 + app_id.len() + 1);
    input.extend_from_slice(&rounded.to_ne_bytes());
    input.extend_from_slice(app_id);
    input.push(u8::from(param_bool_present(creation_params, Tag::RESET_SINCE_ID_ROTATION)));
    let mut id = hmac_sha256(SOFTWARE_UNIQUE_ID_HBK, &input)
        .map_err(|e| anyhow!("Failed to calculate unique id: {e:?}"))?;
    id.truncate(16);
    Ok(id)
}

fn module_hash() -> Option<Vec<u8>> {
    let guard = ENCODED_MODULE_INFO.read().ok()?;
    let encoded = (*guard).clone()?;
    Some(digest::Sha256::hash(&encoded).to_vec())
}

fn build_attestation_extension(
    challenge: &[u8],
    app_id: &[u8],
    unique_id: &[u8],
    tee_params: &[KeyParameter],
    keystore_params: &[KeyParameter],
    creation_params: &[KeyParameter],
) -> Result<Vec<u8>> {
    let module_hash = module_hash();
    let sw = encode_authorization_list(
        keystore_params,
        None,
        Some(app_id),
        module_hash.as_deref(),
        /*include_root_of_trust=*/ false,
    );
    let hw = encode_authorization_list(
        tee_params,
        Some(creation_params),
        None,
        None,
        /*include_root_of_trust=*/ true,
    );

    let mut content = Vec::new();
    content.extend_from_slice(&der_integer_i64(500)); // attestationVersion
    content.extend_from_slice(&der_enumerated(SecurityLevel::TRUSTED_ENVIRONMENT.0 as u32));
    content.extend_from_slice(&der_integer_i64(500)); // keyMintVersion
    content.extend_from_slice(&der_enumerated(SecurityLevel::TRUSTED_ENVIRONMENT.0 as u32));
    content.extend_from_slice(&der_octet_string(challenge));
    content.extend_from_slice(&der_octet_string(unique_id));
    content.extend_from_slice(&sw);
    content.extend_from_slice(&hw);
    Ok(der_sequence(&content))
}

fn key_usage_bits(purposes: &[KeyPurpose]) -> u32 {
    let mut bits = 0u32;
    for p in purposes {
        match *p {
            KeyPurpose::SIGN | KeyPurpose::VERIFY => bits |= 1 << 0,
            KeyPurpose::DECRYPT | KeyPurpose::ENCRYPT => {
                bits |= (1 << 2) | (1 << 3);
            }
            KeyPurpose::WRAP_KEY => bits |= 1 << 2,
            KeyPurpose::AGREE_KEY => bits |= 1 << 4,
            KeyPurpose::ATTEST_KEY => bits |= 1 << 5,
            _ => {}
        }
    }
    bits
}

fn derived_ec_key_size(curve: EcCurve) -> i32 {
    match curve {
        EcCurve::P_224 => 224,
        EcCurve::P_256 | EcCurve::CURVE_25519 => 256,
        EcCurve::P_384 => 384,
        EcCurve::P_521 => 521,
        _ => 0,
    }
}

// ---- Main entry point ----------------------------------------------------------

pub(crate) fn generate_software_key_for_uid(
    caller_uid: AppUid,
    creation_params: &[KeyParameter],
    software_signer: Option<&SoftwareAttestationSigner>,
) -> Result<KeyCreationResult> {
    let algorithm = get_algorithm(creation_params)?;
    let purposes = get_purposes(creation_params);
    let challenge = param_blob(creation_params, Tag::ATTESTATION_CHALLENGE);
    let app_id = param_blob(creation_params, Tag::ATTESTATION_APPLICATION_ID);

    let is_asymmetric = matches!(algorithm, Algorithm::RSA | Algorithm::EC);
    if is_asymmetric {
        if let Some(challenge) = challenge {
            if challenge.len() > MAX_ATTESTATION_CHALLENGE_LEN {
                return Err(anyhow!("Attestation challenge too large: {} bytes", challenge.len()));
            }
        }
        if challenge.is_some() && app_id.is_none() {
            return Err(anyhow!("Attestation challenge requested without application ID"));
        }
    }

    let (key_size_bits, ec_curve, rsa_exponent, is_agree_key) = match algorithm {
        Algorithm::RSA => {
            let key_size = param_int(creation_params, Tag::KEY_SIZE)
                .ok_or_else(|| anyhow!("Missing key size for RSA key"))?;
            let exponent = param_long(creation_params, Tag::RSA_PUBLIC_EXPONENT)
                .unwrap_or(65537) as u64;
            (key_size, EcCurve::P_256, exponent, false)
        }
        Algorithm::EC => {
            let curve = get_ec_curve(creation_params)
                .ok_or_else(|| anyhow!("Missing EC curve for EC key"))?;
            let key_size = param_int(creation_params, Tag::KEY_SIZE)
                .filter(|v| *v > 0)
                .unwrap_or_else(|| derived_ec_key_size(curve));
            let agree = purposes.contains(&KeyPurpose::AGREE_KEY);
            (key_size, curve, 0, agree)
        }
        Algorithm::AES | Algorithm::TRIPLE_DES | Algorithm::HMAC => {
            let key_size = param_int(creation_params, Tag::KEY_SIZE)
                .ok_or_else(|| anyhow!("Missing key size for symmetric key"))?;
            (key_size, EcCurve::P_256, 0, false)
        }
        _ => return Err(anyhow!("Unsupported software-generated algorithm: {:?}", algorithm)),
    };

    let (key_data, key_format_code) = generate_software_key_material(
        algorithm.0,
        key_size_bits,
        rsa_exponent,
        ec_curve.0,
        is_agree_key,
    )
    .context("Failed to generate software key material")?;
    let key_format = if key_format_code == SOFTWARE_KEY_FORMAT_PKCS8 {
        KeyFormat::PKCS8
    } else {
        KeyFormat::RAW
    };
    let soft_params = build_soft_import_params(creation_params);
    let (soft_dev, _, _) = get_keymint_device(&SecurityLevel::SOFTWARE)
        .context("Failed to get software KeyMint device")?;
    let soft_result = map_km_error(soft_dev.importKey(&soft_params, key_format, &key_data, None))
        .context("Software KeyMint rejected generated key material")?;

    let (tee_params, keystore_params) = build_characteristics(creation_params, &soft_result);
    let mut key_characteristics =
        vec![KeyCharacteristics { securityLevel: SecurityLevel::TRUSTED_ENVIRONMENT, authorizations: tee_params.clone() }];
    if !keystore_params.is_empty() {
        key_characteristics.push(KeyCharacteristics {
            securityLevel: SecurityLevel::KEYSTORE,
            authorizations: keystore_params.clone(),
        });
    }

    let marked_blob = wrap_simulated_blob(&soft_result.keyBlob);
    let mut certificate_chain = Vec::new();

    if is_asymmetric {
        let serial = param_blob(creation_params, Tag::CERTIFICATE_SERIAL)
            .filter(|s| !s.is_empty());
        let subject = param_blob(creation_params, Tag::CERTIFICATE_SUBJECT)
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_CERT_SUBJECT_DER);
        let not_before =
            param_date(creation_params, Tag::CERTIFICATE_NOT_BEFORE).unwrap_or(0);
        let not_after = param_date(creation_params, Tag::CERTIFICATE_NOT_AFTER)
            .unwrap_or(UNDEFINED_NOT_AFTER_MS);
        let usage_bits = key_usage_bits(&purposes);
        let is_ca = purposes.contains(&KeyPurpose::ATTEST_KEY);

        if let Some(challenge) = challenge {
            let app_id = app_id.expect("validated above");
            let unique_id = compute_unique_id(creation_params, app_id)?;
            let extension = build_attestation_extension(
                challenge,
                app_id,
                &unique_id,
                &tee_params,
                &keystore_params,
                creation_params,
            )?;

            if let Some(signer) = software_signer {
                let leaf = generate_software_certificate(
                    &key_data,
                    key_format_code,
                    algorithm.0,
                    ec_curve.0,
                    SoftwareCertMode::AttestedExternalSigner,
                    &signer.key_pkcs8,
                    &signer.issuer_subject,
                    serial,
                    subject,
                    not_before,
                    not_after,
                    usage_bits,
                    is_ca,
                    &extension,
                )
                .context("Failed to generate externally-attested software certificate")?;
                certificate_chain.push(Certificate { encodedCertificate: leaf });
            } else {
                let leaf = generate_software_certificate(
                    &key_data,
                    key_format_code,
                    algorithm.0,
                    ec_curve.0,
                    SoftwareCertMode::AttestedRootChain,
                    &[],
                    &[],
                    serial,
                    subject,
                    not_before,
                    not_after,
                    usage_bits,
                    is_ca,
                    &extension,
                )
                .context("Failed to generate attested software certificate")?;
                certificate_chain.push(Certificate { encodedCertificate: leaf });
                let root = software_root_cert_der()
                    .context("Failed to encode software root certificate")?;
                certificate_chain.push(Certificate { encodedCertificate: root });
            }
        } else {
            let is_signing = purposes
                .iter()
                .any(|p| *p == KeyPurpose::SIGN || *p == KeyPurpose::ATTEST_KEY);
            let mode = if is_signing {
                SoftwareCertMode::SelfSigned
            } else {
                SoftwareCertMode::EmptySignature
            };
            let leaf = generate_software_certificate(
                &key_data,
                key_format_code,
                algorithm.0,
                ec_curve.0,
                mode,
                &[],
                &[],
                serial,
                subject,
                not_before,
                not_after,
                usage_bits,
                is_ca,
                &[],
            )
            .context("Failed to generate self-signed software certificate")?;
            certificate_chain.push(Certificate { encodedCertificate: leaf });
        }
    }

    info!(
        "Generated software key for uid={:?}, alg={:?}, key_size={}, challenge={}, signer={}",
        caller_uid,
        algorithm,
        key_size_bits,
        challenge.is_some(),
        software_signer.is_some()
    );
    if certificate_chain.is_empty() && challenge.is_some() {
        warn!("Symmetric software key ignored attestation challenge");
    }

    Ok(KeyCreationResult {
        keyBlob: marked_blob,
        keyCharacteristics: key_characteristics,
        certificateChain: certificate_chain,
    })
}
