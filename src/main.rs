mod auth_token;
mod callback;
mod ffi;
mod service;
mod session;
mod vendor_hal;

use std::ffi::CString;
use std::ptr;

const SERVICE_INSTANCE: &str = "android.hardware.biometrics.fingerprint.IFingerprint/default";

fn main() {
    unsafe {
        ffi::ABinderProcess_setThreadPoolMaxThreadCount(0);
    }
    let vendor = vendor_hal::VendorHal::load();
    if let Some(vendor) = &vendor {
        if let Some(device) = vendor.open_device() {
            session::set_device(device);
            session::install_notify(device);
        }
    }
    let class = service::service_class();
    if class.is_null() {
        ffi::log(6, "AIBinder_Class_define failed");
        std::process::exit(1);
    }
    let instance = match CString::new(SERVICE_INSTANCE) {
        Ok(instance) => instance,
        Err(_) => {
            ffi::log(6, "invalid service instance name");
            std::process::exit(1);
        }
    };
    unsafe {
        let binder = ffi::AIBinder_new(class, ptr::null_mut());
        if binder.is_null() {
            ffi::log(6, "AIBinder_new failed");
            std::process::exit(1);
        }
        ffi::AIBinder_markVintfStability(binder);
        let status = ffi::AServiceManager_addService(binder, instance.as_ptr());
        if status != 0 {
            ffi::log(6, &format!("AServiceManager_addService failed: {status}"));
            ffi::AIBinder_decStrong(binder);
            std::process::exit(1);
        }
        ffi::log(4, "Fingerprint AIDL HAL ready");
        ffi::ABinderProcess_joinThreadPool();
        ffi::AIBinder_decStrong(binder);
    }
}
