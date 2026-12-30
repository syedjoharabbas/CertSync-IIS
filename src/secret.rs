use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use std::ptr;
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_LOCAL_MACHINE, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData,
    CryptUnprotectData,
};

const PREFIX: &str = "dpapi:";
pub const MASK: &str = "********";

pub fn is_sealed(value: &str) -> bool {
    value.starts_with(PREFIX)
}

/// Machine-scoped DPAPI so both the service (LocalSystem) and an elevated admin can read it.
pub fn seal(plain: &str) -> Result<String, String> {
    if plain.is_empty() || is_sealed(plain) {
        return Ok(plain.to_string());
    }
    let mut input = plain.as_bytes().to_vec();
    let blob_in = CRYPT_INTEGER_BLOB { cbData: input.len() as u32, pbData: input.as_mut_ptr() };
    let mut blob_out = CRYPT_INTEGER_BLOB::default();
    let ok = unsafe {
        CryptProtectData(
            &blob_in,
            ptr::null(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
            CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN,
            &mut blob_out,
        )
    };
    if ok == 0 {
        return Err(format!("DPAPI protect failed: {}", std::io::Error::last_os_error()));
    }
    let bytes = unsafe { std::slice::from_raw_parts(blob_out.pbData, blob_out.cbData as usize) }.to_vec();
    unsafe { LocalFree(blob_out.pbData as _) };
    Ok(format!("{PREFIX}{}", STANDARD.encode(bytes)))
}

pub fn reveal(stored: &str) -> Result<String, String> {
    let Some(b64) = stored.strip_prefix(PREFIX) else {
        return Ok(stored.to_string());
    };
    let mut data = STANDARD.decode(b64).map_err(|e| format!("bad secret encoding: {e}"))?;
    let blob_in = CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_mut_ptr() };
    let mut blob_out = CRYPT_INTEGER_BLOB::default();
    let ok = unsafe {
        CryptUnprotectData(
            &blob_in,
            ptr::null_mut(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut blob_out,
        )
    };
    if ok == 0 {
        return Err(format!(
            "DPAPI unprotect failed (secret sealed on another machine?): {}",
            std::io::Error::last_os_error()
        ));
    }
    let bytes = unsafe { std::slice::from_raw_parts(blob_out.pbData, blob_out.cbData as usize) }.to_vec();
    unsafe { LocalFree(blob_out.pbData as _) };
    String::from_utf8(bytes).map_err(|_| "secret is not valid UTF-8".to_string())
}

pub fn reveal_or_empty(stored: &str) -> String {
    reveal(stored).unwrap_or_else(|e| {
        crate::util::log_warn(&e);
        String::new()
    })
}

pub fn masked(stored: &str) -> String {
    if stored.is_empty() { String::new() } else { MASK.to_string() }
}

/// Applies a value coming back from the UI: the mask keeps the old secret, anything else replaces it.
pub fn merge(incoming: &str, existing: &str) -> Result<String, String> {
    if incoming == MASK {
        Ok(existing.to_string())
    } else {
        seal(incoming)
    }
}
