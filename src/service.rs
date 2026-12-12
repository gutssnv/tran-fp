use crate::ffi::{self, AIBinder, AIBinderClass, AParcel};
use std::ffi::c_void;
use std::sync::OnceLock;

const SERVICE_DESCRIPTOR: &[u8] = b"android.hardware.biometrics.fingerprint.IFingerprint\0";

static SERVICE_CLASS: OnceLock<usize> = OnceLock::new();

pub fn service_class() -> *mut AIBinderClass {
    let address = SERVICE_CLASS.get_or_init(|| unsafe {
        ffi::AIBinder_Class_define(
            SERVICE_DESCRIPTOR.as_ptr().cast(),
            Some(service_on_create),
            Some(service_on_destroy),
            Some(service_on_transact),
        ) as usize
    });
    *address as *mut AIBinderClass
}

unsafe extern "C" fn service_on_create(args: *mut c_void) -> *mut c_void {
    args
}

unsafe extern "C" fn service_on_destroy(_user_data: *mut c_void) {}

unsafe extern "C" fn service_on_transact(
    binder: *mut AIBinder,
    code: u32,
    input: *const AParcel,
    output: *mut AParcel,
) -> i32 {
    if binder.is_null() || input.is_null() || output.is_null() {
        return -22;
    }
    match code {
        _ => ffi::STATUS_UNKNOWN_TRANSACTION,
    }
}
