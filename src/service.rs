use crate::ffi::{self, AIBinder, AIBinderClass, AParcel};
use std::ffi::c_void;
use std::sync::OnceLock;

const SERVICE_DESCRIPTOR: &[u8] = b"android.hardware.biometrics.fingerprint.IFingerprint\0";
const INTERFACE_VERSION: i32 = 4;
const INTERFACE_HASH: &str = "41a730a7a6b5aa9cebebce70ee5b5e509b0af6fb";
const GET_SENSOR_PROPS_TRANSACTION: u32 = 1;
const VERSION_TRANSACTION: u32 = 0x00ff_ffff;
const HASH_TRANSACTION: u32 = 0x00ff_fffe;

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
        GET_SENSOR_PROPS_TRANSACTION => {
            let status = ffi::write_ok_status(output);
            if status != ffi::STATUS_OK {
                return status;
            }
            // SensorProps[] kosong (belum ada sensor terdaftar)
            ffi::write_i32(output, 0)
        }
        VERSION_TRANSACTION => {
            let status = ffi::write_ok_status(output);
            if status != ffi::STATUS_OK {
                return status;
            }
            ffi::write_i32(output, INTERFACE_VERSION)
        }
        HASH_TRANSACTION => {
            let status = ffi::write_ok_status(output);
            if status != ffi::STATUS_OK {
                return status;
            }
            ffi::write_string(output, INTERFACE_HASH)
        }
        _ => ffi::STATUS_UNKNOWN_TRANSACTION,
    }
}
