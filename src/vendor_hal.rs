use crate::ffi;
use std::ffi::c_void;
use std::os::raw::c_char;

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

pub struct VendorHal {
    handle: *mut c_void,
    module: *mut c_void,
}

unsafe impl Send for VendorHal {}

impl VendorHal {
    pub fn load() -> Option<Self> {
        for path in MODULE_PATHS {
            let Ok(cpath) = std::ffi::CString::new(path) else {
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

    pub fn module(&self) -> *mut c_void {
        self.module
    }

    pub fn handle(&self) -> *mut c_void {
        self.handle
    }
}
