use crate::app_attest::{
    ANDROID_APP_ID_HASH, ANDROID_INTEGRITY_PUBLIC_KEY_HASH, APPLE_ROOT_KEY_HASH,
    GOOGLE_ECDSA_ROOT_KEY_HASH, GOOGLE_RSA_ROOT_KEY_HASH, IOS_APP_CLIP_APP_ID_HASH, IOS_APP_ID_HASH,
};
use crate::commitments::{attested_id_commitment, face_match_commitment};
use crate::constants::{
    APP_ATTEST_ENV_PRODUCTION, FACE_MATCH_MODE_STRICT, VERIFICATION_METHOD_ATTESTED_CAPTURE_ANDROID,
    VERIFICATION_METHOD_ATTESTED_CAPTURE_IOS,
};

/// What a face match proof commits to: the device attestation it was made under, and the face
/// match mode.
#[derive(Eq)]
pub struct FaceMatch {
    /// The hash of the attestation root key the device's attestation chains to.
    pub root_key_leaf: Field,
    /// The App Attest environment, `APP_ATTEST_ENV_PRODUCTION` for a release build.
    pub environment: u8,
    /// The hash of the attested app's id, as in `app_attest`.
    pub app_id_hash: Field,
    /// The hash of the Play Integrity key on Android, 0 on iOS.
    pub integrity_public_key_hash: Field,
    /// `FACE_MATCH_MODE_REGULAR` or `FACE_MATCH_MODE_STRICT`.
    pub mode: u8,
    /// The Android attestation revocation tree root, 0 on iOS.
    pub revocation_root: Field,
}

impl FaceMatch {
    /// The face match's parameter commitment, as the proof carries it.
    pub fn commitment(self) -> Field {
        face_match_commitment(
            self.root_key_leaf,
            self.environment,
            self.app_id_hash,
            self.integrity_public_key_hash,
            self.mode,
            self.revocation_root,
        )
    }

    /// The commitment of the same parameters as an attested ID entry, which a camera-read ID's
    /// proof carries first.
    pub fn attested_id_commitment(self) -> Field {
        attested_id_commitment(
            self.root_key_leaf,
            self.environment,
            self.app_id_hash,
            self.integrity_public_key_hash,
            self.mode,
            self.revocation_root,
        )
    }

    /// Whether the face match was made under one of Google's attestation root keys, so by an
    /// Android device: its revocation root must then be checked against the registry.
    pub fn is_android(self) -> bool {
        (self.root_key_leaf == GOOGLE_RSA_ROOT_KEY_HASH)
            | (self.root_key_leaf == GOOGLE_ECDSA_ROOT_KEY_HASH)
    }
}

/// Reads a face match out of the face match capsule's payload (`FACE_MATCH_CAPSULE_SLOT`): its
/// parameters in the order the proof commits them, one per Field: root_key_leaf, environment,
/// app_id_hash, integrity_public_key_hash, mode and revocation_root.
pub fn parse_face_match_payload(payload: [Field; 6]) -> FaceMatch {
    // Field-to-integer casts truncate silently, so both casts are range-checked
    let environment = payload[1] as u8;
    assert(environment as Field == payload[1], "face match environment out of range");
    let mode = payload[4] as u8;
    assert(mode as Field == payload[4], "face match mode out of range");

    FaceMatch {
        root_key_leaf: payload[0],
        environment,
        app_id_hash: payload[2],
        integrity_public_key_hash: payload[3],
        mode,
        revocation_root: payload[5],
    }
}

/// Fails unless the L1 verifier would accept `face_match` for a `mode` face match, short of an
/// Android face match's revocation root, which the registry checks: one made in production, in
/// `mode`, either by ZKPassport's iOS app or App Clip under Apple's App Attest root key with no
/// integrity key or revocation root, or by ZKPassport's Android app under one of Google's root keys
/// with ZKPassport's Play Integrity key.
pub fn assert_face_match_policy(face_match: FaceMatch, mode: u8) {
    assert(
        face_match.environment == APP_ATTEST_ENV_PRODUCTION,
        "face match not made in production",
    );
    assert(face_match.mode == mode, "face match mode not the requested one");

    let app_id = face_match.app_id_hash;
    if face_match.is_android() {
        assert(app_id == ANDROID_APP_ID_HASH, "face match app id not ZKPassport's Android app");
        assert(
            face_match.integrity_public_key_hash == ANDROID_INTEGRITY_PUBLIC_KEY_HASH,
            "Android face match not under ZKPassport's Play Integrity key",
        );
    } else {
        assert(
            face_match.root_key_leaf == APPLE_ROOT_KEY_HASH,
            "face match root key not Apple's or Google's attestation root key",
        );
        assert(
            (app_id == IOS_APP_ID_HASH) | (app_id == IOS_APP_CLIP_APP_ID_HASH),
            "face match app id not ZKPassport's iOS app or App Clip",
        );
        assert(
            face_match.integrity_public_key_hash == 0,
            "iOS face match commits an integrity key",
        );
        assert(face_match.revocation_root == 0, "iOS face match commits a revocation root");
    }
}

/// Fails unless the L1 verifier would accept `attestation` as the attested ID entry of a proof
/// made under `method`, short of an Android attestation's revocation root, which the registry
/// checks: made in production with a strict face match, and for 200 by ZKPassport's iOS app (not
/// the App Clip) under Apple's App Attest root key with no integrity key or revocation root, for
/// 201 by ZKPassport's Android app under one of Google's root keys with ZKPassport's Play
/// Integrity key.
pub fn assert_attested_id_policy(attestation: FaceMatch, method: Field) {
    assert(
        attestation.environment == APP_ATTEST_ENV_PRODUCTION,
        "attested ID not made in production",
    );
    assert(attestation.mode == FACE_MATCH_MODE_STRICT, "attested ID face match not strict");

    if method == VERIFICATION_METHOD_ATTESTED_CAPTURE_IOS {
        assert(
            attestation.root_key_leaf == APPLE_ROOT_KEY_HASH,
            "attested ID root key not Apple's App Attest root key",
        );
        assert(
            attestation.app_id_hash == IOS_APP_ID_HASH,
            "attested ID app id not ZKPassport's iOS app",
        );
        assert(
            attestation.integrity_public_key_hash == 0,
            "iOS attested ID commits an integrity key",
        );
        assert(attestation.revocation_root == 0, "iOS attested ID commits a revocation root");
    } else {
        assert(
            method == VERIFICATION_METHOD_ATTESTED_CAPTURE_ANDROID,
            "not a device-attested verification method",
        );
        assert(attestation.is_android(), "attested ID root key not one of Google's root keys");
        assert(
            attestation.app_id_hash == ANDROID_APP_ID_HASH,
            "attested ID app id not ZKPassport's Android app",
        );
        assert(
            attestation.integrity_public_key_hash == ANDROID_INTEGRITY_PUBLIC_KEY_HASH,
            "Android attested ID not under ZKPassport's Play Integrity key",
        );
    }
}
