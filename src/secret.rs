use base64::Engine;
use base64::engine::general_purpose::STANDARD;
#[cfg(windows)]
use std::ptr;
#[cfg(windows)]
use windows_sys::Win32::Foundation::LocalFree;
#[cfg(windows)]
use windows_sys::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_LOCAL_MACHINE, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData,
    CryptUnprotectData,
};

#[cfg(windows)]
const PREFIX: &str = "dpapi:";
#[cfg(not(windows))]
const PREFIX: &str = "box:";
pub const MASK: &str = "********";

pub fn is_sealed(value: &str) -> bool {
    value.starts_with("dpapi:") || value.starts_with("box:")
}

pub fn seal(plain: &str) -> Result<String, String> {
    if plain.is_empty() || is_sealed(plain) {
        return Ok(plain.to_string());
    }
    Ok(format!("{PREFIX}{}", STANDARD.encode(protect(plain.as_bytes())?)))
}

pub fn reveal(stored: &str) -> Result<String, String> {
    let Some(b64) = stored.strip_prefix(PREFIX) else {
        return if is_sealed(stored) { Err("this secret was saved on another system; enter it again".into()) } else { Ok(stored.to_string()) };
    };
    let data = STANDARD.decode(b64).map_err(|e| format!("bad secret encoding: {e}"))?;
    String::from_utf8(unprotect(data)?).map_err(|_| "secret is not valid UTF-8".to_string())
}

/// Machine-scoped DPAPI so both the service (LocalSystem) and an elevated admin can read it.
#[cfg(windows)]
fn protect(plain: &[u8]) -> Result<Vec<u8>, String> {
    let mut input = plain.to_vec();
    let blob_in = CRYPT_INTEGER_BLOB { cbData: input.len() as u32, pbData: input.as_mut_ptr() };
    let mut blob_out = CRYPT_INTEGER_BLOB::default();
    let flags = CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN;
    let ok = unsafe { CryptProtectData(&blob_in, ptr::null(), ptr::null(), ptr::null(), ptr::null(), flags, &mut blob_out) };
    if ok == 0 {
        return Err(format!("DPAPI protect failed: {}", std::io::Error::last_os_error()));
    }
    Ok(take(blob_out))
}

#[cfg(windows)]
fn unprotect(mut data: Vec<u8>) -> Result<Vec<u8>, String> {
    let blob_in = CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_mut_ptr() };
    let mut blob_out = CRYPT_INTEGER_BLOB::default();
    let ok = unsafe { CryptUnprotectData(&blob_in, ptr::null_mut(), ptr::null(), ptr::null(), ptr::null(), CRYPTPROTECT_UI_FORBIDDEN, &mut blob_out) };
    if ok == 0 {
        return Err(format!("DPAPI unprotect failed (secret sealed on another machine?): {}", std::io::Error::last_os_error()));
    }
    Ok(take(blob_out))
}

#[cfg(windows)]
fn take(blob: CRYPT_INTEGER_BLOB) -> Vec<u8> {
    let bytes = unsafe { std::slice::from_raw_parts(blob.pbData, blob.cbData as usize) }.to_vec();
    unsafe { LocalFree(blob.pbData as _) };
    bytes
}

#[cfg(not(windows))]
fn protect(plain: &[u8]) -> Result<Vec<u8>, String> {
    aes::seal(master_key()?, plain)
}

#[cfg(not(windows))]
fn unprotect(data: Vec<u8>) -> Result<Vec<u8>, String> {
    aes::open(master_key()?, data)
}

#[cfg(not(windows))]
static MASTER: std::sync::OnceLock<[u8; 32]> = std::sync::OnceLock::new();

#[cfg(not(windows))]
fn master_key() -> Result<&'static [u8; 32], String> {
    #[cfg(test)]
    return Ok(MASTER.get_or_init(|| [7; 32]));
    #[cfg(not(test))]
    MASTER.get().ok_or("the encryption key is not loaded".into())
}

/// Loads the key that protects saved secrets: CERTSYNC_KEY_FILE, or master.key in the data folder, created on first use.
#[cfg(not(windows))]
pub fn init(dir: &std::path::Path) -> Result<(), String> {
    let custom = std::env::var_os("CERTSYNC_KEY_FILE").map(std::path::PathBuf::from);
    let path = custom.clone().unwrap_or_else(|| dir.join("master.key"));
    if !path.exists() {
        if custom.is_some() {
            return Err(format!("the key file {} does not exist", path.display()));
        }
        if std::fs::read_to_string(dir.join("config.toml")).is_ok_and(|t| t.contains("\"box:")) {
            return Err(format!("{} is missing, so the saved passwords can't be read. Restore it from a backup", path.display()));
        }
        crate::util::write_private(&path, crate::util::random_token(32).as_bytes()).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    if text.trim().len() < 32 {
        return Err(format!("the key in {} is too short", path.display()));
    }
    let digest = ring::digest::digest(&ring::digest::SHA256, text.trim().as_bytes());
    let mut key = [0u8; 32];
    key.copy_from_slice(digest.as_ref());
    let _ = MASTER.set(key);
    Ok(())
}

#[cfg_attr(windows, allow(dead_code))]
mod aes {
    use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
    use ring::rand::SecureRandom;

    fn cipher(key: &[u8; 32]) -> Result<LessSafeKey, String> {
        UnboundKey::new(&AES_256_GCM, key).map(LessSafeKey::new).map_err(|_| "bad key".to_string())
    }

    pub fn seal(key: &[u8; 32], plain: &[u8]) -> Result<Vec<u8>, String> {
        let mut nonce = [0u8; NONCE_LEN];
        ring::rand::SystemRandom::new().fill(&mut nonce).map_err(|_| "no random numbers available".to_string())?;
        let mut data = plain.to_vec();
        cipher(key)?.seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::empty(), &mut data).map_err(|_| "encryption failed".to_string())?;
        Ok([nonce.to_vec(), data].concat())
    }

    pub fn open(key: &[u8; 32], mut data: Vec<u8>) -> Result<Vec<u8>, String> {
        if data.len() < NONCE_LEN {
            return Err("damaged secret".into());
        }
        let mut body = data.split_off(NONCE_LEN);
        let nonce = Nonce::try_assume_unique_for_key(&data).map_err(|_| "damaged secret".to_string())?;
        let plain = cipher(key)?.open_in_place(nonce, Aad::empty(), &mut body).map_err(|_| "cannot decrypt a saved secret (was master.key replaced?)".to_string())?;
        Ok(plain.to_vec())
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes_round_trip_and_tampering() {
        let key = [7u8; 32];
        let sealed = aes::seal(&key, b"pw").unwrap();
        assert_ne!(sealed, aes::seal(&key, b"pw").unwrap());
        assert_eq!(aes::open(&key, sealed.clone()).unwrap(), b"pw");
        assert!(aes::open(&[8u8; 32], sealed.clone()).is_err());
        let mut bad = sealed;
        *bad.last_mut().unwrap() ^= 1;
        assert!(aes::open(&key, bad).is_err());
        let other = if PREFIX == "box:" { "dpapi:AAAA" } else { "box:AAAA" };
        assert!(reveal(other).is_err());
    }
}
