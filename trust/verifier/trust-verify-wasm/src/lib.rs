//! WebAssembly front end of the evidence checker: a small byte-buffer ABI with
//! no imports from the host (same style as the public geometer-verify browser
//! module). All decisions live in `trust-verify-core`; this file only moves bytes.
//!
//! Protocol: the caller `allocate`s a buffer, writes the request JSON into it,
//! calls `run`, reads the little-endian u32 length and then that many JSON
//! bytes from the returned pointer, and finally `deallocate`s both buffers.
//! The request fields are documented in `trust_verify_core::request`.

/// Hands the caller a zeroed buffer of `len` bytes inside the module's memory.
#[unsafe(no_mangle)]
pub extern "C" fn allocate(len: usize) -> *mut u8 {
    Box::into_raw(vec![0u8; len].into_boxed_slice()) as *mut u8
}

/// Frees a buffer from `allocate` or `run`.
///
/// # Safety
/// `ptr` and `len` must be exactly a live pointer and length returned by this
/// module, passed once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn deallocate(ptr: *mut u8, len: usize) {
    unsafe { drop(Box::from_raw(std::ptr::slice_from_raw_parts_mut(ptr, len))) };
}

/// Same work as `run` without the pointer handling; used by tests and by Rust callers.
pub fn run_bytes(input: &[u8]) -> Vec<u8> {
    trust_verify_core::request::run(input)
}

/// Checks the evidence described by the request JSON at `ptr..ptr+len`.
/// The output starts with a little-endian u32 length followed by the result JSON.
///
/// # Safety
/// `ptr`/`len` must describe a live buffer from `allocate`. The caller frees
/// the input and the returned buffer (length = 4 + the stored length).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn run(ptr: *const u8, len: usize) -> *mut u8 {
    let json = run_bytes(unsafe { std::slice::from_raw_parts(ptr, len) });
    let mut out = Vec::with_capacity(json.len() + 4);
    out.extend_from_slice(&(json.len() as u32).to_le_bytes());
    out.extend_from_slice(&json);
    Box::into_raw(out.into_boxed_slice()) as *mut u8
}
