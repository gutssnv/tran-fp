use crate::auth_token;
use crate::callback::SessionCallback;
use crate::ffi::{self, AIBinder, AIBinderClass, AParcel};
use crate::vendor_hal::{
    FingerprintDevice, FingerprintMsg, FINGERPRINT_ACQUIRED, FINGERPRINT_AUTHENTICATED,
    FINGERPRINT_ERROR, FINGERPRINT_TEMPLATE_ENROLLING, FINGERPRINT_TEMPLATE_ENUMERATING,
    FINGERPRINT_TEMPLATE_REMOVED,
};
use std::ffi::{c_void, CString};
use std::os::raw::c_int;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};

const SESSION_DESCRIPTOR: &[u8] = b"android.hardware.biometrics.fingerprint.ISession\0";
const SESSION_VERSION: i32 = 4;
const SESSION_HASH: &str = "41a730a7a6b5aa9cebebce70ee5b5e509b0af6fb";

const CANCEL_DESCRIPTOR: &[u8] = b"android.hardware.biometrics.common.ICancellationSignal\0";
const CANCEL_VERSION: i32 = 4;
const CANCEL_HASH: &str = "8a6cd86630181a4df6f20056259ec200ffe39209";

const VERSION_TRANSACTION: u32 = 0x00ff_ffff;
const HASH_TRANSACTION: u32 = 0x00ff_fffe;

const ENROLL_TIMEOUT_SECONDS: u32 = 60;

struct Session {
    callback: SessionCallback,
    user_id: u32,
    challenge: u64,
    pending: Vec<i32>,
}

unsafe impl Send for Session {}

static SESSION: Mutex<Option<Session>> = Mutex::new(None);
static DEVICE: AtomicUsize = AtomicUsize::new(0);
static SESSION_CLASS: OnceLock<usize> = OnceLock::new();
static CANCEL_CLASS: OnceLock<usize> = OnceLock::new();

pub fn set_device(device: *mut FingerprintDevice) {
    DEVICE.store(device as usize, Ordering::Relaxed);
}

fn device() -> *mut FingerprintDevice {
    DEVICE.load(Ordering::Relaxed) as *mut FingerprintDevice
}

pub fn install_notify(device: *mut FingerprintDevice) {
    if device.is_null() {
        return;
    }
    let set_notify = unsafe { (*device).set_notify };
    if let Some(set_notify) = set_notify {
        let status = unsafe { set_notify(device, Some(fingerprint_notify)) };
        ffi::log(4, &format!("vendor set_notify: {status}"));
    }
}

fn user_id() -> u32 {
    SESSION
        .lock()
        .ok()
        .and_then(|guard| guard.as_ref().map(|session| session.user_id))
        .unwrap_or(0)
}

fn send(action: impl FnOnce(&SessionCallback)) {
    let callback = SESSION
        .lock()
        .ok()
        .and_then(|guard| guard.as_ref().and_then(|session| session.callback.clone_ref()));
    if let Some(callback) = callback {
        action(&callback);
    }
}

fn map_acquired(info: c_int) -> (i8, i32) {
    match info {
        0 => (1, 0),
        1 => (2, 0),
        2 => (3, 0),
        3 => (4, 0),
        4 => (5, 0),
        5 => (6, 0),
        6 => (8, 0),
        value if value >= 1000 => (7, value - 1000),
        _ => (3, 0),
    }
}

fn map_error(error: c_int) -> (i8, i32) {
    match error {
        1..=7 => (error as i8, 0),
        value if value >= 1000 => (7, value - 1000),
        _ => (0, 0),
    }
}

unsafe extern "C" fn fingerprint_notify(msg: *const FingerprintMsg) {
    if msg.is_null() {
        return;
    }
    let msg = &*msg;
    match msg.msg_type {
        FINGERPRINT_ERROR => {
            let (error, vendor) = map_error(msg.data.error);
            send(|callback| callback.on_error(error, vendor));
        }
        FINGERPRINT_ACQUIRED => {
            let (info, vendor) = map_acquired(msg.data.acquired.acquired_info);
            send(|callback| callback.on_acquired(info, vendor));
        }
        FINGERPRINT_TEMPLATE_ENROLLING => {
            let enroll = msg.data.enroll;
            send(|callback| {
                callback.on_enrollment_progress(
                    enroll.finger.fid as i32,
                    enroll.samples_remaining as i32,
                )
            });
        }
        FINGERPRINT_TEMPLATE_REMOVED => {
            let removed = msg.data.removed;
            let ids = {
                let Ok(mut guard) = SESSION.lock() else {
                    return;
                };
                let Some(session) = guard.as_mut() else {
                    return;
                };
                if removed.finger.fid != 0 {
                    session.pending.push(removed.finger.fid as i32);
                }
                if removed.remaining_templates == 0 {
                    Some(std::mem::take(&mut session.pending))
                } else {
                    None
                }
            };
            if let Some(ids) = ids {
                send(|callback| callback.on_enrollments_removed(&ids));
            }
        }
        FINGERPRINT_AUTHENTICATED => {
            let authenticated = msg.data.authenticated;
            let finger_id = authenticated.finger.fid as i32;
            if finger_id != 0 {
                let hat = authenticated.hat;
                send(|callback| callback.on_authentication_succeeded(finger_id, &hat));
            } else {
                send(|callback| callback.on_authentication_failed());
            }
        }
        FINGERPRINT_TEMPLATE_ENUMERATING => {
            let enumerated = msg.data.enumerated;
            let ids = {
                let Ok(mut guard) = SESSION.lock() else {
                    return;
                };
                let Some(session) = guard.as_mut() else {
                    return;
                };
                if enumerated.finger.fid != 0 {
                    session.pending.push(enumerated.finger.fid as i32);
                }
                if enumerated.remaining_templates == 0 {
                    Some(std::mem::take(&mut session.pending))
                } else {
                    None
                }
            };
            if let Some(ids) = ids {
                send(|callback| callback.on_enrollments_enumerated(&ids));
            }
        }
        _ => {}
    }
}

fn session_class() -> *mut AIBinderClass {
    let address = SESSION_CLASS.get_or_init(|| unsafe {
        ffi::AIBinder_Class_define(
            SESSION_DESCRIPTOR.as_ptr().cast(),
            Some(no_create),
            Some(no_destroy),
            Some(session_on_transact),
        ) as usize
    });
    *address as *mut AIBinderClass
}

fn cancel_class() -> *mut AIBinderClass {
    let address = CANCEL_CLASS.get_or_init(|| unsafe {
        ffi::AIBinder_Class_define(
            CANCEL_DESCRIPTOR.as_ptr().cast(),
            Some(no_create),
            Some(no_destroy),
            Some(cancel_on_transact),
        ) as usize
    });
    *address as *mut AIBinderClass
}

unsafe extern "C" fn no_create(args: *mut c_void) -> *mut c_void {
    args
}

unsafe extern "C" fn no_destroy(_user_data: *mut c_void) {}

pub fn create(user_id: u32, callback: *mut AIBinder) -> *mut AIBinder {
    let callback = unsafe { SessionCallback::from_binder(callback) };
    {
        let Ok(mut guard) = SESSION.lock() else {
            return std::ptr::null_mut();
        };
        *guard = Some(Session {
            callback,
            user_id,
            challenge: 0,
            pending: Vec::new(),
        });
    }

    let device = device();
    if !device.is_null() {
        let path = format!("/data/vendor_de/{user_id}/fpdata");
        let _ = std::fs::create_dir_all(&path);
        if let Ok(path) = CString::new(path) {
            if let Some(set_active_group) = unsafe { (*device).set_active_group } {
                let status = unsafe { set_active_group(device, user_id, path.as_ptr()) };
                ffi::log(4, &format!("vendor set_active_group({user_id}): {status}"));
            }
        }
    }

    unsafe { ffi::AIBinder_new(session_class(), std::ptr::null_mut()) }
}

fn new_cancellation_signal() -> *mut AIBinder {
    unsafe { ffi::AIBinder_new(cancel_class(), std::ptr::null_mut()) }
}

unsafe fn reply_with_cancellation(output: *mut AParcel) -> i32 {
    let cancel = new_cancellation_signal();
    if cancel.is_null() {
        return -12;
    }
    let mut status = ffi::write_ok_status(output);
    if status == ffi::STATUS_OK {
        status = ffi::write_strong_binder(output, cancel);
    }
    ffi::AIBinder_decStrong(cancel);
    status
}

unsafe extern "C" fn session_on_transact(
    binder: *mut AIBinder,
    code: u32,
    input: *const AParcel,
    output: *mut AParcel,
) -> i32 {
    if binder.is_null() || input.is_null() || output.is_null() {
        return -22;
    }
    let device = device();
    match code {
        1 => {
            let challenge = if device.is_null() {
                0
            } else {
                match (*device).pre_enroll {
                    Some(pre_enroll) => pre_enroll(device),
                    None => 0,
                }
            };
            if let Ok(mut guard) = SESSION.lock() {
                if let Some(session) = guard.as_mut() {
                    session.challenge = challenge;
                }
            }
            send(|callback| callback.on_challenge_generated(challenge));
            ffi::write_ok_status(output)
        }
        2 => {
            let challenge = ffi::read_i64(input).unwrap_or(0) as u64;
            if let Ok(mut guard) = SESSION.lock() {
                if let Some(session) = guard.as_mut() {
                    session.challenge = 0;
                }
            }
            send(|callback| callback.on_challenge_revoked(challenge));
            ffi::write_ok_status(output)
        }
        3 | 16 => {
            let token = auth_token::read_hardware_auth_token(input).unwrap_or_default();
            if !device.is_null() {
                if let Some(enroll) = (*device).enroll {
                    let status =
                        enroll(device, &token, user_id(), ENROLL_TIMEOUT_SECONDS);
                    ffi::log(4, &format!("vendor enroll: {status}"));
                }
            }
            reply_with_cancellation(output)
        }
        4 | 15 => {
            let operation_id = ffi::read_i64(input).unwrap_or(0) as u64;
            if !device.is_null() {
                if let Some(authenticate) = (*device).authenticate {
                    let status = authenticate(device, operation_id, user_id());
                    ffi::log(4, &format!("vendor authenticate: {status}"));
                }
            }
            reply_with_cancellation(output)
        }
        5 | 17 => reply_with_cancellation(output),
        6 => {
            if !device.is_null() {
                if let Some(enumerate) = (*device).enumerate {
                    let status = enumerate(device);
                    ffi::log(4, &format!("vendor enumerate: {status}"));
                }
            }
            ffi::write_ok_status(output)
        }
        7 => {
            let ids = ffi::read_int_array(input).unwrap_or_default();
            if !device.is_null() {
                if let Some(remove) = (*device).remove {
                    for id in ids {
                        let status = remove(device, user_id(), id as u32);
                        ffi::log(4, &format!("vendor remove({id}): {status}"));
                    }
                }
            }
            ffi::write_ok_status(output)
        }
        8 => {
            let id = if device.is_null() {
                0
            } else {
                match (*device).get_authenticator_id {
                    Some(get_id) => get_id(device),
                    None => 0,
                }
            };
            send(|callback| callback.on_authenticator_id_retrieved(id));
            ffi::write_ok_status(output)
        }
        9 => {
            let id = if device.is_null() {
                0
            } else {
                match (*device).get_authenticator_id {
                    Some(get_id) => get_id(device),
                    None => 0,
                }
            };
            send(|callback| callback.on_authenticator_id_invalidated(id));
            ffi::write_ok_status(output)
        }
        10 => {
            let _ = auth_token::read_hardware_auth_token(input);
            send(|callback| callback.on_lockout_cleared());
            ffi::write_ok_status(output)
        }
        11 => {
            let callback = SESSION
                .lock()
                .ok()
                .and_then(|mut guard| guard.take())
                .map(|session| session.callback);
            if let Some(callback) = callback {
                callback.on_session_closed();
            }
            ffi::write_ok_status(output)
        }
        22 => {
            let _value = ffi::read_i32(input).unwrap_or(0);
            ffi::write_ok_status(output)
        }
        VERSION_TRANSACTION => {
            let status = ffi::write_ok_status(output);
            if status != ffi::STATUS_OK {
                return status;
            }
            ffi::write_i32(output, SESSION_VERSION)
        }
        HASH_TRANSACTION => {
            let status = ffi::write_ok_status(output);
            if status != ffi::STATUS_OK {
                return status;
            }
            ffi::write_string(output, SESSION_HASH)
        }
        12 | 13 | 14 | 18 | 19 | 20 | 21 => ffi::write_ok_status(output),
        _ => ffi::STATUS_UNKNOWN_TRANSACTION,
    }
}

unsafe extern "C" fn cancel_on_transact(
    binder: *mut AIBinder,
    code: u32,
    _input: *const AParcel,
    output: *mut AParcel,
) -> i32 {
    if binder.is_null() || output.is_null() {
        return -22;
    }
    match code {
        1 => {
            let device = device();
            if !device.is_null() {
                if let Some(cancel) = (*device).cancel {
                    let status = cancel(device);
                    ffi::log(4, &format!("vendor cancel: {status}"));
                }
            }
            ffi::STATUS_OK
        }
        VERSION_TRANSACTION => {
            let status = ffi::write_ok_status(output);
            if status != ffi::STATUS_OK {
                return status;
            }
            ffi::write_i32(output, CANCEL_VERSION)
        }
        HASH_TRANSACTION => {
            let status = ffi::write_ok_status(output);
            if status != ffi::STATUS_OK {
                return status;
            }
            ffi::write_string(output, CANCEL_HASH)
        }
        _ => ffi::STATUS_UNKNOWN_TRANSACTION,
    }
}
