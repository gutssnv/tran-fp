use std::ffi::{c_void, CString};
use std::os::raw::{c_char, c_int};
use std::ptr;

#[repr(C)]
pub struct AIBinder {
    _private: [u8; 0],
}

#[repr(C)]
pub struct AIBinderClass {
    _private: [u8; 0],
}

#[repr(C)]
pub struct AParcel {
    _private: [u8; 0],
}

#[repr(C)]
pub struct AStatus {
    _private: [u8; 0],
}

#[repr(C)]
pub struct AIBinderDeathRecipient {
    _private: [u8; 0],
}

pub type BinderDeathCallback = unsafe extern "C" fn(*mut c_void);

pub type StringAllocator = unsafe extern "C" fn(*mut c_void, i32, *mut *mut c_char) -> bool;

pub type ByteArrayAllocator = unsafe extern "C" fn(*mut c_void, i32, *mut *mut i8) -> bool;

pub type IntArrayAllocator = unsafe extern "C" fn(*mut c_void, i32, *mut *mut i32) -> bool;

#[link(name = "binder_ndk")]
unsafe extern "C" {
    pub fn ABinderProcess_setThreadPoolMaxThreadCount(num_threads: u32);
    pub fn ABinderProcess_joinThreadPool();

    pub fn AIBinder_Class_define(
        interface_descriptor: *const c_char,
        on_create: Option<unsafe extern "C" fn(*mut c_void) -> *mut c_void>,
        on_destroy: Option<unsafe extern "C" fn(*mut c_void)>,
        on_transact: Option<
            unsafe extern "C" fn(*mut AIBinder, u32, *const AParcel, *mut AParcel) -> i32,
        >,
    ) -> *mut AIBinderClass;
    pub fn AIBinder_new(class: *const AIBinderClass, args: *mut c_void) -> *mut AIBinder;
    pub fn AIBinder_getUserData(binder: *mut AIBinder) -> *mut c_void;
    pub fn AIBinder_associateClass(binder: *mut AIBinder, class: *const AIBinderClass) -> bool;
    pub fn AIBinder_markVintfStability(binder: *mut AIBinder);
    pub fn AIBinder_incStrong(binder: *mut AIBinder);
    pub fn AIBinder_decStrong(binder: *mut AIBinder);
    pub fn AIBinder_DeathRecipient_new(
        on_dead: Option<BinderDeathCallback>,
    ) -> *mut AIBinderDeathRecipient;
    pub fn AIBinder_DeathRecipient_delete(recipient: *mut AIBinderDeathRecipient);
    pub fn AIBinder_linkToDeath(
        binder: *mut AIBinder,
        recipient: *mut AIBinderDeathRecipient,
        cookie: *mut c_void,
    ) -> i32;
    pub fn AIBinder_unlinkToDeath(
        binder: *mut AIBinder,
        recipient: *mut AIBinderDeathRecipient,
        cookie: *mut c_void,
    ) -> i32;
    pub fn AIBinder_prepareTransaction(binder: *mut AIBinder, input: *mut *mut AParcel) -> i32;
    pub fn AIBinder_transact(
        binder: *mut AIBinder,
        code: u32,
        input: *mut *mut AParcel,
        output: *mut *mut AParcel,
        flags: u32,
    ) -> i32;
    pub fn AServiceManager_addService(binder: *const AIBinder, name: *const c_char) -> i32;

    pub fn AParcel_create() -> *mut AParcel;
    pub fn AParcel_delete(parcel: *mut AParcel);
    pub fn AParcel_readInt32(parcel: *const AParcel, value: *mut i32) -> i32;
    pub fn AParcel_readInt32Array(
        parcel: *const AParcel,
        array_data: *mut c_void,
        allocator: Option<IntArrayAllocator>,
    ) -> i32;
    pub fn AParcel_readInt64(parcel: *const AParcel, value: *mut i64) -> i32;
    pub fn AParcel_readString(
        parcel: *const AParcel,
        string_data: *mut c_void,
        allocator: Option<StringAllocator>,
    ) -> i32;
    pub fn AParcel_readStrongBinder(parcel: *const AParcel, binder: *mut *mut AIBinder) -> i32;
    pub fn AParcel_readByteArray(
        parcel: *const AParcel,
        array_data: *mut c_void,
        allocator: Option<ByteArrayAllocator>,
    ) -> i32;
    pub fn AParcel_readStatusHeader(parcel: *const AParcel, status: *mut *mut AStatus) -> i32;
    pub fn AParcel_writeStrongBinder(parcel: *mut AParcel, binder: *mut AIBinder) -> i32;
    pub fn AParcel_writeByteArray(parcel: *mut AParcel, array_data: *const i8, length: i32) -> i32;
    pub fn AParcel_writeInt32Array(
        parcel: *mut AParcel,
        array_data: *const i32,
        length: i32,
    ) -> i32;
    pub fn AParcel_writeInt32(parcel: *mut AParcel, value: i32) -> i32;
    pub fn AParcel_writeInt64(parcel: *mut AParcel, value: i64) -> i32;
    pub fn AParcel_writeBool(parcel: *mut AParcel, value: bool) -> i32;
    pub fn AParcel_writeByte(parcel: *mut AParcel, value: i8) -> i32;
    pub fn AParcel_writeFloat(parcel: *mut AParcel, value: f32) -> i32;
    pub fn AParcel_writeString(parcel: *mut AParcel, value: *const c_char, length: i32) -> i32;
    pub fn AParcel_writeStatusHeader(parcel: *mut AParcel, status: *const AStatus) -> i32;

    pub fn AStatus_newOk() -> *mut AStatus;
    pub fn AStatus_isOk(status: *const AStatus) -> bool;
    pub fn AStatus_delete(status: *mut AStatus);
}

#[link(name = "log")]
unsafe extern "C" {
    fn __android_log_print(
        priority: c_int,
        tag: *const c_char,
        format: *const c_char,
        ...
    ) -> c_int;
}

pub const STATUS_OK: i32 = 0;
pub const STATUS_UNKNOWN_TRANSACTION: i32 = -74;
pub const STATUS_UNEXPECTED_NULL: i32 = i32::MIN + 8;

pub fn log(priority: i32, message: &str) {
    let message = message.replace('\0', "�");
    let Ok(message) = CString::new(message) else {
        return;
    };
    unsafe {
        __android_log_print(
            priority,
            b"fingerprintHal\0".as_ptr().cast(),
            b"%s\0".as_ptr().cast(),
            message.as_ptr(),
        );
    }
}

struct StringBuffer {
    bytes: Vec<u8>,
    is_null: bool,
}

unsafe extern "C" fn allocate_string(
    context: *mut c_void,
    length: i32,
    output: *mut *mut c_char,
) -> bool {
    if context.is_null() || output.is_null() {
        return false;
    }
    let context = &mut *context.cast::<StringBuffer>();
    if length < 0 {
        context.bytes.clear();
        context.is_null = true;
        *output = ptr::null_mut();
        return true;
    }
    let length = usize::try_from(length).unwrap_or(0).max(1);
    context.bytes.clear();
    if context.bytes.try_reserve_exact(length).is_err() {
        return false;
    }
    context.bytes.resize(length, 0);
    context.is_null = false;
    *output = context.bytes.as_mut_ptr().cast();
    true
}

pub unsafe fn read_i32(parcel: *const AParcel) -> Result<i32, i32> {
    let mut value = 0;
    let status = AParcel_readInt32(parcel, &mut value);
    if status == STATUS_OK {
        Ok(value)
    } else {
        Err(status)
    }
}

pub unsafe fn read_i64(parcel: *const AParcel) -> Result<i64, i32> {
    let mut value = 0;
    let status = AParcel_readInt64(parcel, &mut value);
    if status == STATUS_OK {
        Ok(value)
    } else {
        Err(status)
    }
}

pub unsafe fn read_string(parcel: *const AParcel) -> Result<Option<String>, i32> {
    let mut buffer = StringBuffer {
        bytes: Vec::new(),
        is_null: false,
    };
    let status = AParcel_readString(
        parcel,
        (&mut buffer as *mut StringBuffer).cast(),
        Some(allocate_string),
    );
    if status != STATUS_OK {
        return Err(status);
    }
    if buffer.is_null {
        return Ok(None);
    }
    let end = buffer
        .bytes
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(buffer.bytes.len());
    Ok(Some(
        String::from_utf8_lossy(&buffer.bytes[..end]).into_owned(),
    ))
}

pub unsafe fn write_i32(parcel: *mut AParcel, value: i32) -> i32 {
    AParcel_writeInt32(parcel, value)
}

pub unsafe fn write_i64(parcel: *mut AParcel, value: i64) -> i32 {
    AParcel_writeInt64(parcel, value)
}

pub unsafe fn write_bool(parcel: *mut AParcel, value: bool) -> i32 {
    AParcel_writeBool(parcel, value)
}

pub unsafe fn write_byte(parcel: *mut AParcel, value: i8) -> i32 {
    AParcel_writeByte(parcel, value)
}

pub unsafe fn write_float(parcel: *mut AParcel, value: f32) -> i32 {
    AParcel_writeFloat(parcel, value)
}

pub unsafe fn write_string(parcel: *mut AParcel, value: &str) -> i32 {
    let Ok(value) = CString::new(value) else {
        return -22;
    };
    let Ok(length) = i32::try_from(value.as_bytes().len()) else {
        return -22;
    };
    AParcel_writeString(parcel, value.as_ptr(), length)
}

pub unsafe fn write_ok_status(parcel: *mut AParcel) -> i32 {
    let status = AStatus_newOk();
    if status.is_null() {
        return i32::MIN;
    }
    let result = AParcel_writeStatusHeader(parcel, status);
    AStatus_delete(status);
    result
}

pub unsafe fn write_strong_binder(parcel: *mut AParcel, binder: *mut AIBinder) -> i32 {
    AParcel_writeStrongBinder(parcel, binder)
}

pub unsafe fn write_int_array(parcel: *mut AParcel, values: &[i32]) -> i32 {
    AParcel_writeInt32Array(parcel, values.as_ptr(), values.len() as i32)
}

pub unsafe fn write_byte_array(parcel: *mut AParcel, values: &[u8]) -> i32 {
    AParcel_writeByteArray(parcel, values.as_ptr().cast(), values.len() as i32)
}

struct ByteBuffer {
    bytes: Vec<u8>,
    is_null: bool,
}

unsafe extern "C" fn allocate_byte_array(
    context: *mut c_void,
    length: i32,
    output: *mut *mut i8,
) -> bool {
    if context.is_null() || output.is_null() {
        return false;
    }
    let context = &mut *context.cast::<ByteBuffer>();
    if length < 0 {
        context.bytes.clear();
        context.is_null = true;
        *output = ptr::null_mut();
        return true;
    }
    let length = length as usize;
    context.bytes.clear();
    if context.bytes.try_reserve_exact(length).is_err() {
        return false;
    }
    context.bytes.resize(length, 0);
    context.is_null = false;
    *output = context.bytes.as_mut_ptr().cast();
    true
}

pub unsafe fn read_byte_array(parcel: *const AParcel) -> Result<Option<Vec<u8>>, i32> {
    let mut buffer = ByteBuffer {
        bytes: Vec::new(),
        is_null: false,
    };
    let status = AParcel_readByteArray(
        parcel,
        (&mut buffer as *mut ByteBuffer).cast(),
        Some(allocate_byte_array),
    );
    if status != STATUS_OK {
        return Err(status);
    }
    if buffer.is_null {
        return Ok(None);
    }
    Ok(Some(buffer.bytes))
}

struct IntBuffer {
    values: Vec<i32>,
    is_null: bool,
}

unsafe extern "C" fn allocate_int_array(
    context: *mut c_void,
    length: i32,
    output: *mut *mut i32,
) -> bool {
    if context.is_null() || output.is_null() {
        return false;
    }
    let context = &mut *context.cast::<IntBuffer>();
    if length < 0 {
        context.values.clear();
        context.is_null = true;
        *output = ptr::null_mut();
        return true;
    }
    let length = length as usize;
    context.values.clear();
    if context.values.try_reserve_exact(length).is_err() {
        return false;
    }
    context.values.resize(length, 0);
    context.is_null = false;
    *output = context.values.as_mut_ptr();
    true
}

pub unsafe fn read_int_array(parcel: *const AParcel) -> Result<Vec<i32>, i32> {
    let mut buffer = IntBuffer {
        values: Vec::new(),
        is_null: false,
    };
    let status = AParcel_readInt32Array(
        parcel,
        (&mut buffer as *mut IntBuffer).cast(),
        Some(allocate_int_array),
    );
    if status != STATUS_OK {
        return Err(status);
    }
    if buffer.is_null {
        return Ok(Vec::new());
    }
    Ok(buffer.values)
}

pub const FLAG_ONEWAY: u32 = 0x01;

pub unsafe fn transact_oneway(
    target: *mut AIBinder,
    code: u32,
    write: impl FnOnce(*mut AParcel) -> i32,
) -> i32 {
    let mut input: *mut AParcel = ptr::null_mut();
    let mut status = AIBinder_prepareTransaction(target, &mut input);
    if status != STATUS_OK {
        return status;
    }
    status = write(input);
    if status != STATUS_OK {
        if !input.is_null() {
            AParcel_delete(input);
        }
        return status;
    }
    let mut output: *mut AParcel = ptr::null_mut();
    status = AIBinder_transact(target, code, &mut input, &mut output, FLAG_ONEWAY);
    if !output.is_null() {
        AParcel_delete(output);
    }
    if !input.is_null() {
        AParcel_delete(input);
    }
    status
}
