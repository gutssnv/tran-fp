use crate::ffi::{self, AParcel};

// Legacy hw_auth_token_t from hardware/hw_auth_token.h (packed, 69 bytes).
#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
pub struct HwAuthToken {
    pub version: u8,
    pub challenge: u64,
    pub user_id: u64,
    pub authenticator_id: u64,
    pub authenticator_type: u32,
    pub timestamp: i64,
    pub hmac: [u8; 32],
}

// AIDL blob: size, challenge, userId, authenticatorId, authenticatorType,
// Timestamp typed object (presence + size + milliSeconds) and mac byte array.
const AIDL_TOKEN_SIZE: i32 = 4 + 8 + 8 + 8 + 4 + (4 + 12) + (4 + 32);
const AIDL_TIMESTAMP_SIZE: i32 = 4 + 8;

impl HwAuthToken {
    pub fn from_aidl(challenge: u64, user_id: u64, authenticator_id: u64, auth_type: u32, millis: i64, mac: &[u8]) -> Self {
        let mut hmac = [0u8; 32];
        let count = mac.len().min(hmac.len());
        hmac[..count].copy_from_slice(&mac[..count]);
        Self {
            version: 0,
            challenge,
            user_id,
            authenticator_id,
            authenticator_type: auth_type,
            timestamp: millis.saturating_mul(1_000_000),
            hmac,
        }
    }
}

pub unsafe fn read_hardware_auth_token(parcel: *const AParcel) -> Option<HwAuthToken> {
    let present = ffi::read_i32(parcel).ok()?;
    if present == 0 {
        return None;
    }
    let _size = ffi::read_i32(parcel).ok()?;
    let challenge = ffi::read_i64(parcel).ok()? as u64;
    let user_id = ffi::read_i64(parcel).ok()? as u64;
    let authenticator_id = ffi::read_i64(parcel).ok()? as u64;
    let authenticator_type = ffi::read_i32(parcel).ok()? as u32;
    let timestamp_present = ffi::read_i32(parcel).ok()?;
    let mut millis = 0i64;
    if timestamp_present != 0 {
        let _timestamp_size = ffi::read_i32(parcel).ok()?;
        millis = ffi::read_i64(parcel).ok()?;
    }
    let mac = ffi::read_byte_array(parcel).ok()??;
    Some(HwAuthToken::from_aidl(
        challenge,
        user_id,
        authenticator_id,
        authenticator_type,
        millis,
        &mac,
    ))
}

pub unsafe fn write_hardware_auth_token(parcel: *mut AParcel, token: &HwAuthToken) -> i32 {
    let mut status = ffi::write_i32(parcel, 1);
    if status != ffi::STATUS_OK {
        return status;
    }
    status = ffi::write_i32(parcel, AIDL_TOKEN_SIZE);
    if status != ffi::STATUS_OK {
        return status;
    }
    for value in [
        token.challenge as i64,
        token.user_id as i64,
        token.authenticator_id as i64,
    ] {
        status = ffi::write_i64(parcel, value);
        if status != ffi::STATUS_OK {
            return status;
        }
    }
    status = ffi::write_i32(parcel, token.authenticator_type as i32);
    if status != ffi::STATUS_OK {
        return status;
    }
    status = ffi::write_i32(parcel, 1);
    if status != ffi::STATUS_OK {
        return status;
    }
    status = ffi::write_i32(parcel, AIDL_TIMESTAMP_SIZE);
    if status != ffi::STATUS_OK {
        return status;
    }
    status = ffi::write_i64(parcel, token.timestamp / 1_000_000);
    if status != ffi::STATUS_OK {
        return status;
    }
    ffi::write_byte_array(parcel, &token.hmac)
}
