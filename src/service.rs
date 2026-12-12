use crate::ffi::{self, AIBinder, AIBinderClass, AParcel};
use crate::session;
use std::ffi::c_void;
use std::ptr;
use std::sync::OnceLock;

const SERVICE_DESCRIPTOR: &[u8] = b"android.hardware.biometrics.fingerprint.IFingerprint\0";
const INTERFACE_VERSION: i32 = 4;
const INTERFACE_HASH: &str = "41a730a7a6b5aa9cebebce70ee5b5e509b0af6fb";
const GET_SENSOR_PROPS_TRANSACTION: u32 = 1;
const CREATE_SESSION_TRANSACTION: u32 = 2;
const VERSION_TRANSACTION: u32 = 0x00ff_ffff;
const HASH_TRANSACTION: u32 = 0x00ff_fffe;

const SENSOR_ID: i32 = 0;
const SENSOR_STRENGTH_STRONG: i8 = 2;
const MAX_ENROLLMENTS_PER_USER: i32 = 5;
const SENSOR_TYPE_POWER_BUTTON: i8 = 4;

struct Component {
    component_id: &'static str,
    hardware_version: &'static str,
    firmware_version: &'static str,
    serial_number: &'static str,
    software_version: &'static str,
}

const COMPONENTS: [Component; 1] = [Component {
    component_id: "fingerprint.silead",
    hardware_version: "",
    firmware_version: "",
    serial_number: "",
    software_version: "",
}];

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
            let status = ffi::write_i32(output, 1);
            if status != ffi::STATUS_OK {
                return status;
            }
            write_sensor_props(output)
        }
        CREATE_SESSION_TRANSACTION => {
            let _sensor_id = ffi::read_i32(input).unwrap_or(0);
            let user_id = ffi::read_i32(input).unwrap_or(0);
            let mut callback: *mut AIBinder = ptr::null_mut();
            let status = ffi::AParcel_readStrongBinder(input, &mut callback);
            if status != ffi::STATUS_OK || callback.is_null() {
                return ffi::STATUS_UNEXPECTED_NULL;
            }
            let session = session::create(user_id as u32, callback);
            if session.is_null() {
                return -12;
            }
            let status = ffi::write_ok_status(output);
            if status != ffi::STATUS_OK {
                ffi::AIBinder_decStrong(session);
                return status;
            }
            let status = ffi::write_strong_binder(output, session);
            ffi::AIBinder_decStrong(session);
            status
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

// Parcel strings are a length in UTF-16 units followed by the data, padded to
// a four byte boundary.
fn string_size(value: &str) -> i32 {
    let units = value.encode_utf16().count() as i32;
    if units == 0 {
        4
    } else {
        4 + ((units * 2 + 3) & !3)
    }
}

fn component_size(component: &Component) -> i32 {
    4 + string_size(component.component_id)
        + string_size(component.hardware_version)
        + string_size(component.firmware_version)
        + string_size(component.serial_number)
        + string_size(component.software_version)
}

// Size prefix, sensor id, sensor strength, max enrollments and the
// ComponentInfo typed array (length, then a presence int and a blob per
// component).
fn common_props_size() -> i32 {
    let components: i32 = COMPONENTS.iter().map(|c| 4 + component_size(c)).sum();
    4 + 4 + 4 + 4 + 4 + components
}

// Size prefix, CommonProps presence and blob, sensor type, empty
// SensorLocation array, four booleans and a null TouchDetectionParameters.
fn sensor_props_size() -> i32 {
    4 + 4 + common_props_size() + 4 + 4 + 4 * 4 + 4
}

unsafe fn write_component(parcel: *mut AParcel, component: &Component) -> i32 {
    let mut status = ffi::write_i32(parcel, component_size(component));
    for value in [
        component.component_id,
        component.hardware_version,
        component.firmware_version,
        component.serial_number,
        component.software_version,
    ] {
        if status != ffi::STATUS_OK {
            return status;
        }
        status = ffi::write_string(parcel, value);
    }
    status
}

unsafe fn write_common_props(parcel: *mut AParcel) -> i32 {
    let mut status = ffi::write_i32(parcel, common_props_size());
    if status != ffi::STATUS_OK {
        return status;
    }
    status = ffi::write_i32(parcel, SENSOR_ID);
    if status != ffi::STATUS_OK {
        return status;
    }
    status = ffi::write_byte(parcel, SENSOR_STRENGTH_STRONG);
    if status != ffi::STATUS_OK {
        return status;
    }
    status = ffi::write_i32(parcel, MAX_ENROLLMENTS_PER_USER);
    if status != ffi::STATUS_OK {
        return status;
    }
    status = ffi::write_i32(parcel, COMPONENTS.len() as i32);
    for component in &COMPONENTS {
        if status != ffi::STATUS_OK {
            return status;
        }
        status = ffi::write_i32(parcel, 1);
        if status != ffi::STATUS_OK {
            return status;
        }
        status = write_component(parcel, component);
    }
    status
}

unsafe fn write_sensor_props(parcel: *mut AParcel) -> i32 {
    let mut status = ffi::write_i32(parcel, sensor_props_size());
    if status != ffi::STATUS_OK {
        return status;
    }
    status = ffi::write_i32(parcel, 1);
    if status != ffi::STATUS_OK {
        return status;
    }
    status = write_common_props(parcel);
    if status != ffi::STATUS_OK {
        return status;
    }
    status = ffi::write_byte(parcel, SENSOR_TYPE_POWER_BUTTON);
    if status != ffi::STATUS_OK {
        return status;
    }
    status = ffi::write_i32(parcel, 0);
    for value in [false; 4] {
        if status != ffi::STATUS_OK {
            return status;
        }
        status = ffi::write_bool(parcel, value);
    }
    if status != ffi::STATUS_OK {
        return status;
    }
    ffi::write_i32(parcel, 0)
}
