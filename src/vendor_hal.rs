use crate::auth_token::HwAuthToken;
use crate::ffi;
use std::ffi::{c_void, CString};
use std::os::raw::{c_char, c_int};
use std::ptr;

#[link(name = "dl")]
extern "C" {
    fn dlopen(filename: *const c_char, flag: i32) -> *mut c_void;
    fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
}

const RTLD_NOW: i32 = 2;

const MODULE_PATHS: [&str; 3] = [
    "/vendor/lib64/hw/fingerprint.silead.default.so",
    "/vendor/lib64/hw/fingerprint.silead.so",
    "/vendor/lib64/hw/fingerprint.default.so",
];

#[repr(C)]
pub struct HwModule {
    tag: u32,
    module_api_version: u16,
    hal_api_version: u16,
    id: *const c_char,
    name: *const c_char,
    author: *const c_char,
    methods: *mut HwModuleMethods,
    dso: *mut c_void,
    reserved: [u64; 31],
}

#[repr(C)]
pub struct HwModuleMethods {
    open: Option<
        unsafe extern "C" fn(*const HwModule, *const c_char, *mut *mut HwDevice) -> c_int,
    >,
}

#[repr(C)]
pub struct HwDevice {
    tag: u32,
    version: u32,
    module: *mut HwModule,
    reserved: [u32; 12],
    close: Option<unsafe extern "C" fn(*mut HwDevice) -> c_int>,
}

pub type NotifyFn = unsafe extern "C" fn(*const FingerprintMsg);

#[repr(C)]
pub struct FingerprintDevice {
    pub common: HwDevice,
    pub notify: Option<NotifyFn>,
    pub set_notify: Option<unsafe extern "C" fn(*mut FingerprintDevice, Option<NotifyFn>) -> c_int>,
    pub pre_enroll: Option<unsafe extern "C" fn(*mut FingerprintDevice) -> u64>,
    pub enroll: Option<
        unsafe extern "C" fn(*mut FingerprintDevice, *const HwAuthToken, u32, u32) -> c_int,
    >,
    pub post_enroll: Option<unsafe extern "C" fn(*mut FingerprintDevice) -> c_int>,
    pub get_authenticator_id: Option<unsafe extern "C" fn(*mut FingerprintDevice) -> u64>,
    pub cancel: Option<unsafe extern "C" fn(*mut FingerprintDevice) -> c_int>,
    pub enumerate: Option<unsafe extern "C" fn(*mut FingerprintDevice) -> c_int>,
    pub remove: Option<unsafe extern "C" fn(*mut FingerprintDevice, u32, u32) -> c_int>,
    pub set_active_group:
        Option<unsafe extern "C" fn(*mut FingerprintDevice, u32, *const c_char) -> c_int>,
    pub authenticate: Option<unsafe extern "C" fn(*mut FingerprintDevice, u64, u32) -> c_int>,
    pub reserved: [*mut c_void; 4],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct FingerprintFingerId {
    pub gid: u32,
    pub fid: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct FingerprintEnroll {
    pub finger: FingerprintFingerId,
    pub samples_remaining: u32,
    pub msg: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct FingerprintIterator {
    pub finger: FingerprintFingerId,
    pub remaining_templates: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct FingerprintAcquired {
    pub acquired_info: c_int,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct FingerprintAuthenticated {
    pub finger: FingerprintFingerId,
    pub hat: HwAuthToken,
}

#[repr(C)]
pub union FingerprintMsgData {
    pub error: c_int,
    pub enroll: FingerprintEnroll,
    pub enumerated: FingerprintIterator,
    pub removed: FingerprintIterator,
    pub acquired: FingerprintAcquired,
    pub authenticated: FingerprintAuthenticated,
}

#[repr(C)]
pub struct FingerprintMsg {
    pub msg_type: c_int,
    pub data: FingerprintMsgData,
}

pub const FINGERPRINT_ERROR: c_int = -1;
pub const FINGERPRINT_ACQUIRED: c_int = 1;
pub const FINGERPRINT_TEMPLATE_ENROLLING: c_int = 3;
pub const FINGERPRINT_TEMPLATE_REMOVED: c_int = 4;
pub const FINGERPRINT_AUTHENTICATED: c_int = 5;
pub const FINGERPRINT_TEMPLATE_ENUMERATING: c_int = 6;

pub struct VendorHal {
    handle: *mut c_void,
    module: *mut c_void,
}

unsafe impl Send for VendorHal {}

impl VendorHal {
    pub fn load() -> Option<Self> {
        for path in MODULE_PATHS {
            let Ok(cpath) = CString::new(path) else {
                continue;
            };
            let handle = unsafe { dlopen(cpath.as_ptr(), RTLD_NOW) };
            if handle.is_null() {
                continue;
            }
            let module =
                unsafe { dlsym(handle, b"HAL_MODULE_INFO_SYM\0".as_ptr().cast::<c_char>()) };
            if module.is_null() {
                continue;
            }
            ffi::log(4, &format!("vendor fingerprint module loaded from {path}"));
            return Some(Self { handle, module });
        }
        ffi::log(5, "no vendor fingerprint module could be loaded");
        None
    }

    pub fn open_device(&self) -> Option<*mut FingerprintDevice> {
        let module = self.module.cast::<HwModule>();
        if module.is_null() {
            return None;
        }
        let methods = unsafe { (*module).methods };
        if methods.is_null() {
            ffi::log(5, "vendor module has no methods");
            return None;
        }
        let Some(open) = (unsafe { (*methods).open }) else {
            ffi::log(5, "vendor module has no open method");
            return None;
        };
        let mut device: *mut HwDevice = ptr::null_mut();
        let status = unsafe { open(module, ptr::null(), &mut device) };
        if status != 0 || device.is_null() {
            ffi::log(5, &format!("vendor open failed: {status}"));
            return None;
        }
        Some(device.cast::<FingerprintDevice>())
    }

    pub fn handle(&self) -> *mut c_void {
        self.handle
    }
}
