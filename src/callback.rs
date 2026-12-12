use crate::auth_token::{self, HwAuthToken};
use crate::ffi::{self, AIBinder, AIBinderClass, AParcel};
use std::ffi::c_void;
use std::sync::OnceLock;

const CALLBACK_DESCRIPTOR: &[u8] = b"android.hardware.biometrics.fingerprint.ISessionCallback\0";

static CALLBACK_CLASS: OnceLock<usize> = OnceLock::new();

fn callback_class() -> *mut AIBinderClass {
    let address = CALLBACK_CLASS.get_or_init(|| unsafe {
        ffi::AIBinder_Class_define(
            CALLBACK_DESCRIPTOR.as_ptr().cast(),
            Some(no_create),
            Some(no_destroy),
            Some(unexpected_transact),
        ) as usize
    });
    *address as *mut AIBinderClass
}

unsafe extern "C" fn no_create(args: *mut c_void) -> *mut c_void {
    args
}

unsafe extern "C" fn no_destroy(_user_data: *mut c_void) {}

unsafe extern "C" fn unexpected_transact(
    _binder: *mut AIBinder,
    _code: u32,
    _input: *const AParcel,
    _output: *mut AParcel,
) -> i32 {
    ffi::STATUS_UNKNOWN_TRANSACTION
}

const ON_CHALLENGE_GENERATED: u32 = 1;
const ON_CHALLENGE_REVOKED: u32 = 2;
const ON_ACQUIRED: u32 = 3;
const ON_ERROR: u32 = 4;
const ON_ENROLLMENT_PROGRESS: u32 = 5;
const ON_AUTHENTICATION_SUCCEEDED: u32 = 6;
const ON_AUTHENTICATION_FAILED: u32 = 7;
const ON_LOCKOUT_TIMED: u32 = 8;
const ON_LOCKOUT_PERMANENT: u32 = 9;
const ON_LOCKOUT_CLEARED: u32 = 10;
const ON_INTERACTION_DETECTED: u32 = 11;
const ON_ENROLLMENTS_ENUMERATED: u32 = 12;
const ON_ENROLLMENTS_REMOVED: u32 = 13;
const ON_AUTHENTICATOR_ID_RETRIEVED: u32 = 14;
const ON_AUTHENTICATOR_ID_INVALIDATED: u32 = 15;
const ON_SESSION_CLOSED: u32 = 16;

pub struct SessionCallback {
    binder: *mut AIBinder,
}

unsafe impl Send for SessionCallback {}

impl SessionCallback {
    // Takes ownership of the strong reference in `binder`.
    pub unsafe fn from_binder(binder: *mut AIBinder) -> Self {
        if !binder.is_null() && !ffi::AIBinder_associateClass(binder, callback_class()) {
            ffi::log(5, "failed to associate the session callback class");
        }
        Self { binder }
    }

    pub fn clone_ref(&self) -> Option<Self> {
        if self.binder.is_null() {
            return None;
        }
        unsafe { ffi::AIBinder_incStrong(self.binder) };
        Some(Self {
            binder: self.binder,
        })
    }

    fn call(&self, code: u32, write: impl FnOnce(*mut AParcel) -> i32) {
        if self.binder.is_null() {
            return;
        }
        let status = unsafe { ffi::transact_oneway(self.binder, code, write) };
        if status != ffi::STATUS_OK {
            ffi::log(5, &format!("session callback {code} failed: {status}"));
        }
    }

    pub fn on_challenge_generated(&self, challenge: u64) {
        self.call(ON_CHALLENGE_GENERATED, |parcel| unsafe {
            ffi::write_i64(parcel, challenge as i64)
        });
    }

    pub fn on_challenge_revoked(&self, challenge: u64) {
        self.call(ON_CHALLENGE_REVOKED, |parcel| unsafe {
            ffi::write_i64(parcel, challenge as i64)
        });
    }

    pub fn on_acquired(&self, info: i8, vendor_code: i32) {
        self.call(ON_ACQUIRED, |parcel| unsafe {
            let status = ffi::write_byte(parcel, info);
            if status != ffi::STATUS_OK {
                return status;
            }
            ffi::write_i32(parcel, vendor_code)
        });
    }

    pub fn on_error(&self, error: i8, vendor_code: i32) {
        self.call(ON_ERROR, |parcel| unsafe {
            let status = ffi::write_byte(parcel, error);
            if status != ffi::STATUS_OK {
                return status;
            }
            ffi::write_i32(parcel, vendor_code)
        });
    }

    pub fn on_enrollment_progress(&self, finger_id: i32, remaining: i32) {
        self.call(ON_ENROLLMENT_PROGRESS, |parcel| unsafe {
            let status = ffi::write_i32(parcel, finger_id);
            if status != ffi::STATUS_OK {
                return status;
            }
            ffi::write_i32(parcel, remaining)
        });
    }

    pub fn on_authentication_succeeded(&self, finger_id: i32, token: &HwAuthToken) {
        self.call(ON_AUTHENTICATION_SUCCEEDED, |parcel| unsafe {
            let status = ffi::write_i32(parcel, finger_id);
            if status != ffi::STATUS_OK {
                return status;
            }
            auth_token::write_hardware_auth_token(parcel, token)
        });
    }

    pub fn on_authentication_failed(&self) {
        self.call(ON_AUTHENTICATION_FAILED, |_| ffi::STATUS_OK);
    }

    pub fn on_lockout_timed(&self, timeout_ms: i64) {
        self.call(ON_LOCKOUT_TIMED, |parcel| unsafe {
            ffi::write_i64(parcel, timeout_ms)
        });
    }

    pub fn on_lockout_permanent(&self) {
        self.call(ON_LOCKOUT_PERMANENT, |_| ffi::STATUS_OK);
    }

    pub fn on_lockout_cleared(&self) {
        self.call(ON_LOCKOUT_CLEARED, |_| ffi::STATUS_OK);
    }

    pub fn on_interaction_detected(&self) {
        self.call(ON_INTERACTION_DETECTED, |_| ffi::STATUS_OK);
    }

    pub fn on_enrollments_enumerated(&self, finger_ids: &[i32]) {
        self.call(ON_ENROLLMENTS_ENUMERATED, |parcel| unsafe {
            ffi::write_int_array(parcel, finger_ids)
        });
    }

    pub fn on_enrollments_removed(&self, finger_ids: &[i32]) {
        self.call(ON_ENROLLMENTS_REMOVED, |parcel| unsafe {
            ffi::write_int_array(parcel, finger_ids)
        });
    }

    pub fn on_authenticator_id_retrieved(&self, authenticator_id: u64) {
        self.call(ON_AUTHENTICATOR_ID_RETRIEVED, |parcel| unsafe {
            ffi::write_i64(parcel, authenticator_id as i64)
        });
    }

    pub fn on_authenticator_id_invalidated(&self, authenticator_id: u64) {
        self.call(ON_AUTHENTICATOR_ID_INVALIDATED, |parcel| unsafe {
            ffi::write_i64(parcel, authenticator_id as i64)
        });
    }

    pub fn on_session_closed(&self) {
        self.call(ON_SESSION_CLOSED, |_| ffi::STATUS_OK);
    }
}

impl Drop for SessionCallback {
    fn drop(&mut self) {
        if !self.binder.is_null() {
            unsafe { ffi::AIBinder_decStrong(self.binder) };
            self.binder = std::ptr::null_mut();
        }
    }
}
