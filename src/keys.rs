use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ring::signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P384_SHA384_ASN1_SIGNING, EcdsaKeyPair, KeyPair, RsaKeyPair,
};
use x509_parser::prelude::*;

const OID_RSA: &[u8] = &[0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];
const OID_EC: &[u8] = &[0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];

/// One DER TLV: (tag, content, bytes consumed).
pub fn tlv(data: &[u8]) -> Option<(u8, &[u8], usize)> {
    let tag = *data.first()?;
    let first = *data.get(1)? as usize;
    let (len, hdr) = if first < 0x80 {
        (first, 2)
    } else {
        let n = first & 0x7F;
        if n == 0 || n > 4 || data.len() < 2 + n {
            return None;
        }
        (data[2..2 + n].iter().fold(0usize, |acc, b| (acc << 8) | *b as usize), 2 + n)
    };
    let end = hdr.checked_add(len)?;
    (end <= data.len()).then(|| (tag, &data[hdr..end], end))
}

fn children(mut data: &[u8]) -> Vec<(u8, &[u8], &[u8])> {
    let mut out = Vec::new();
    while let Some((tag, content, used)) = tlv(data) {
        out.push((tag, content, &data[..used]));
        data = &data[used..];
    }
    out
}

fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes: Vec<u8> = len.to_be_bytes().iter().copied().skip_while(|b| *b == 0).collect();
        out.push(0x80 | bytes.len() as u8);
        out.extend(bytes);
    }
    out.extend_from_slice(content);
    out
}

fn wrap_pkcs8(alg_id: &[u8], private_key: &[u8]) -> Vec<u8> {
    let mut body = der(0x02, &[0]);
    body.extend(der(0x30, alg_id));
    body.extend(der(0x04, private_key));
    der(0x30, &body)
}

pub fn pkcs1_to_pkcs8(pkcs1: &[u8]) -> Vec<u8> {
    let mut alg = OID_RSA.to_vec();
    alg.extend([0x05, 0x00]);
    wrap_pkcs8(&alg, pkcs1)
}

pub fn sec1_to_pkcs8(sec1: &[u8]) -> Result<Vec<u8>, String> {
    let (_, seq, _) = tlv(sec1).ok_or("malformed EC private key")?;
    let curve = children(seq)
        .into_iter()
        .find(|(tag, _, _)| *tag == 0xA0)
        .map(|(_, inner, _)| inner.to_vec())
        .ok_or("EC private key does not name its curve")?;
    let mut alg = OID_EC.to_vec();
    alg.extend(curve);
    Ok(wrap_pkcs8(&alg, sec1))
}

/// Public key bytes as they appear in a certificate's SubjectPublicKeyInfo.
pub fn public_key_of(pkcs8: &[u8]) -> Result<Vec<u8>, String> {
    if let Ok(k) = RsaKeyPair::from_pkcs8(pkcs8) {
        return Ok(k.public_key().as_ref().to_vec());
    }
    let rng = ring::rand::SystemRandom::new();
    for alg in [&ECDSA_P256_SHA256_ASN1_SIGNING, &ECDSA_P384_SHA384_ASN1_SIGNING] {
        if let Ok(k) = EcdsaKeyPair::from_pkcs8(alg, pkcs8, &rng) {
            return Ok(k.public_key().as_ref().to_vec());
        }
    }
    Err("unsupported private key (expected RSA 2048+ or ECDSA P-256/P-384)".into())
}

pub struct CertMeta {
    pub public_key: Vec<u8>,
    pub subject_raw: Vec<u8>,
    pub issuer_raw: Vec<u8>,
    pub is_ca: bool,
}

pub fn cert_meta(der: &[u8]) -> Result<CertMeta, String> {
    let (_, c) = parse_x509_certificate(der).map_err(|e| format!("invalid certificate: {e}"))?;
    let self_signed = c.subject().as_raw() == c.issuer().as_raw();
    Ok(CertMeta {
        public_key: c.public_key().subject_public_key.data.to_vec(),
        subject_raw: c.subject().as_raw().to_vec(),
        issuer_raw: c.issuer().as_raw().to_vec(),
        is_ca: c.is_ca() || self_signed,
    })
}

pub fn pkcs7_certs(data: &[u8]) -> Option<Vec<Vec<u8>>> {
    let (0x30, content_info, _) = tlv(data)? else { return None };
    let (_, explicit, _) = children(content_info).into_iter().find(|(t, _, _)| *t == 0xA0)?;
    let (0x30, signed_data, _) = tlv(explicit)? else { return None };
    let (_, certs, _) = children(signed_data).into_iter().find(|(t, _, _)| *t == 0xA0)?;
    let list: Vec<Vec<u8>> = children(certs).into_iter().filter(|(t, _, _)| *t == 0x30).map(|(_, _, whole)| whole.to_vec()).collect();
    (!list.is_empty()).then_some(list)
}

pub struct PemBlock {
    pub label: String,
    pub der: Vec<u8>,
    pub legacy_encrypted: bool,
}

pub fn pem_blocks(text: &str) -> Vec<PemBlock> {
    let mut out = Vec::new();
    let mut label: Option<String> = None;
    let mut body = String::new();
    let mut legacy = false;
    for line in text.lines().map(str::trim) {
        if let Some(l) = line.strip_prefix("-----BEGIN ").and_then(|l| l.strip_suffix("-----")) {
            label = Some(l.to_string());
            body.clear();
            legacy = false;
        } else if line.starts_with("-----END ") {
            if let Some(l) = label.take()
                && let Ok(der) = STANDARD.decode(&body) {
                    out.push(PemBlock { label: l, der, legacy_encrypted: legacy });
                }
        } else if label.is_some() {
            if line.contains(':') {
                legacy |= line.starts_with("Proc-Type") && line.contains("ENCRYPTED");
            } else {
                body.push_str(line);
            }
        }
    }
    out
}

pub fn decrypt_pkcs8(der: &[u8], passwords: &[String]) -> Result<Vec<u8>, String> {
    let info = pkcs8::EncryptedPrivateKeyInfoRef::try_from(der).map_err(|e| format!("bad encrypted key: {e}"))?;
    for pw in passwords {
        if let Ok(doc) = info.decrypt(pw.as_bytes()) {
            return Ok(doc.as_bytes().to_vec());
        }
    }
    Err("encrypted private key: none of the known passwords work".into())
}

/// Parses any private key encoding we accept into unencrypted PKCS#8 DER.
pub fn private_key_from_block(label: &str, der: &[u8], legacy: bool, passwords: &[String]) -> Result<Vec<u8>, String> {
    if legacy {
        return Err("key uses legacy OpenSSL encryption; convert it with: openssl pkcs8 -topk8 -in old.key -out new.key".into());
    }
    let pkcs8 = match label {
        "PRIVATE KEY" => der.to_vec(),
        "RSA PRIVATE KEY" => pkcs1_to_pkcs8(der),
        "EC PRIVATE KEY" => sec1_to_pkcs8(der)?,
        "ENCRYPTED PRIVATE KEY" => decrypt_pkcs8(der, passwords)?,
        other => return Err(format!("unsupported key block '{other}'")),
    };
    public_key_of(&pkcs8)?;
    Ok(pkcs8)
}

/// For binary .key files: try every DER key encoding.
pub fn private_key_from_der(der: &[u8], passwords: &[String]) -> Result<Vec<u8>, String> {
    if public_key_of(der).is_ok() {
        return Ok(der.to_vec());
    }
    if let Ok(k) = decrypt_pkcs8(der, passwords) {
        return Ok(k);
    }
    let rsa = pkcs1_to_pkcs8(der);
    if public_key_of(&rsa).is_ok() {
        return Ok(rsa);
    }
    if let Ok(ec) = sec1_to_pkcs8(der)
        && public_key_of(&ec).is_ok() {
            return Ok(ec);
        }
    Err("not a recognised private key".into())
}

/// Minimal zip reader (stored + deflate), enough for CA download bundles.
pub fn unzip(data: &[u8]) -> Result<Vec<(String, Vec<u8>)>, String> {
    const MAX_ENTRY: usize = 20 * 1024 * 1024;
    let u16_at = |o: usize| data.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]]) as usize);
    let u32_at = |o: usize| data.get(o..o + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize);
    let eocd = (0..data.len().saturating_sub(21))
        .rev()
        .take(66_000)
        .find(|&i| u32_at(i) == Some(0x0605_4b50))
        .ok_or("not a zip file")?;
    let count = u16_at(eocd + 10).ok_or("bad zip")?;
    let mut p = u32_at(eocd + 16).ok_or("bad zip")?;
    let mut out = Vec::new();
    for _ in 0..count.min(500) {
        if u32_at(p) != Some(0x0201_4b50) {
            return Err("corrupt zip directory".into());
        }
        let flags = u16_at(p + 8).unwrap_or(0);
        let method = u16_at(p + 10).unwrap_or(0);
        let csize = u32_at(p + 20).unwrap_or(0);
        let usize_ = u32_at(p + 24).unwrap_or(0);
        let (nlen, xlen, clen) = (u16_at(p + 28).unwrap_or(0), u16_at(p + 30).unwrap_or(0), u16_at(p + 32).unwrap_or(0));
        let local = u32_at(p + 42).unwrap_or(0);
        let name = String::from_utf8_lossy(data.get(p + 46..p + 46 + nlen).ok_or("bad zip")?).into_owned();
        p += 46 + nlen + xlen + clen;
        if name.ends_with('/') {
            continue;
        }
        if flags & 1 != 0 {
            return Err(format!("{name}: password-protected zip files are not supported; extract it first"));
        }
        if u32_at(local) != Some(0x0403_4b50) {
            return Err("corrupt zip entry".into());
        }
        let start = local + 30 + u16_at(local + 26).unwrap_or(0) + u16_at(local + 28).unwrap_or(0);
        let raw = data.get(start..start + csize).ok_or("truncated zip")?;
        if usize_ > MAX_ENTRY {
            return Err(format!("{name}: entry too large"));
        }
        let bytes = match method {
            0 => raw.to_vec(),
            8 => miniz_oxide::inflate::decompress_to_vec_with_limit(raw, MAX_ENTRY).map_err(|e| format!("{name}: {e:?}"))?,
            m => return Err(format!("{name}: unsupported compression method {m}")),
        };
        out.push((name, bytes));
    }
    Ok(out)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyType {
    Rsa(usize),
    EcP256,
    EcP384,
}

impl KeyType {
    pub fn parse(s: &str) -> Result<KeyType, String> {
        match s {
            "rsa2048" => Ok(KeyType::Rsa(2048)),
            "rsa3072" => Ok(KeyType::Rsa(3072)),
            "rsa4096" => Ok(KeyType::Rsa(4096)),
            "ecdsa-p256" => Ok(KeyType::EcP256),
            "ecdsa-p384" => Ok(KeyType::EcP384),
            other => Err(format!("unknown key type '{other}'")),
        }
    }
}

pub fn generate_key(kind: KeyType) -> Result<Vec<u8>, String> {
    match kind {
        KeyType::Rsa(bits) => {
            use pkcs8::EncodePrivateKey;
            let key = rsa::PrivateKey::new(&mut getrandom::SysRng, bits).map_err(|e| format!("RSA key generation failed: {e}"))?;
            Ok(key.to_pkcs8_der().map_err(|e| e.to_string())?.as_bytes().to_vec())
        }
        KeyType::EcP256 => Ok(rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(|e| e.to_string())?.serialize_der()),
        KeyType::EcP384 => Ok(rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).map_err(|e| e.to_string())?.serialize_der()),
    }
}

pub struct Subject<'a> {
    pub common_name: &'a str,
    pub sans: &'a [String],
    pub organization: &'a str,
    pub org_unit: &'a str,
    pub locality: &'a str,
    pub state: &'a str,
    pub country: &'a str,
}

pub fn build_csr(pkcs8: &[u8], kind: KeyType, s: &Subject) -> Result<String, String> {
    let alg = match kind {
        KeyType::Rsa(_) => &rcgen::PKCS_RSA_SHA256,
        KeyType::EcP256 => &rcgen::PKCS_ECDSA_P256_SHA256,
        KeyType::EcP384 => &rcgen::PKCS_ECDSA_P384_SHA384,
    };
    let key = rcgen::KeyPair::from_pkcs8_der_and_sign_algo(&pkcs8.to_vec().into(), alg).map_err(|e| e.to_string())?;
    let mut params = rcgen::CertificateParams::new(s.sans.to_vec()).map_err(|e| e.to_string())?;
    let mut dn = rcgen::DistinguishedName::new();
    dn.push(rcgen::DnType::CommonName, s.common_name);
    for (t, v) in [
        (rcgen::DnType::OrganizationName, s.organization),
        (rcgen::DnType::OrganizationalUnitName, s.org_unit),
        (rcgen::DnType::LocalityName, s.locality),
        (rcgen::DnType::StateOrProvinceName, s.state),
        (rcgen::DnType::CountryName, s.country),
    ] {
        if !v.trim().is_empty() {
            dn.push(t, v.trim());
        }
    }
    params.distinguished_name = dn;
    params.serialize_request(&key).map_err(|e| e.to_string())?.pem().map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn self_signed(pkcs8: &[u8], kind: KeyType, name: &str) -> Vec<u8> {
        let alg = match kind {
            KeyType::Rsa(_) => &rcgen::PKCS_RSA_SHA256,
            KeyType::EcP256 => &rcgen::PKCS_ECDSA_P256_SHA256,
            KeyType::EcP384 => &rcgen::PKCS_ECDSA_P384_SHA384,
        };
        let kp = rcgen::KeyPair::from_pkcs8_der_and_sign_algo(&pkcs8.to_vec().into(), alg).unwrap();
        rcgen::CertificateParams::new(vec![name.to_string()]).unwrap().self_signed(&kp).unwrap().der().to_vec()
    }

    #[test]
    fn rsa_key_matches_its_certificate_in_every_encoding() {
        let pkcs8 = generate_key(KeyType::Rsa(2048)).unwrap();
        let cert = self_signed(&pkcs8, KeyType::Rsa(2048), "rsa.test");
        let pubkey = cert_meta(&cert).unwrap().public_key;
        assert_eq!(public_key_of(&pkcs8).unwrap(), pubkey);

        let (_, inner) = children(tlv(&pkcs8).unwrap().1).into_iter().find(|(t, _, _)| *t == 0x04).map(|(t, c, _)| (t, c)).unwrap();
        let from_pkcs1 = private_key_from_block("RSA PRIVATE KEY", inner, false, &[]).unwrap();
        assert_eq!(public_key_of(&from_pkcs1).unwrap(), pubkey);
        assert_eq!(public_key_of(&private_key_from_der(inner, &[]).unwrap()).unwrap(), pubkey);
    }

    #[test]
    fn ec_keys_and_encrypted_pkcs8() {
        use pkcs8::PrivateKeyInfoRef;
        for kind in [KeyType::EcP256, KeyType::EcP384] {
            let pkcs8 = generate_key(kind).unwrap();
            let cert = self_signed(&pkcs8, kind, "ec.test");
            assert_eq!(public_key_of(&pkcs8).unwrap(), cert_meta(&cert).unwrap().public_key);
        }
        let pkcs8 = generate_key(KeyType::EcP256).unwrap();
        let info = PrivateKeyInfoRef::try_from(pkcs8.as_slice()).unwrap();
        let enc = info.encrypt_with_rng(&mut getrandom::SysRng, b"s3cret").unwrap();
        let back = private_key_from_block("ENCRYPTED PRIVATE KEY", enc.as_bytes(), false, &["nope".into(), "s3cret".into()]).unwrap();
        assert_eq!(public_key_of(&back).unwrap(), public_key_of(&pkcs8).unwrap());
    }

    #[test]
    fn pem_detects_legacy_encryption() {
        let pem = "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,00\n\nAAAA\n-----END RSA PRIVATE KEY-----\n";
        let b = pem_blocks(pem);
        assert_eq!(b.len(), 1);
        assert!(b[0].legacy_encrypted);
        assert!(private_key_from_block(&b[0].label, &b[0].der, true, &[]).is_err());
    }

    #[test]
    fn csr_contains_subject() {
        let pkcs8 = generate_key(KeyType::EcP256).unwrap();
        let sans = vec!["shop.example.com".to_string(), "www.shop.example.com".to_string()];
        let pem = build_csr(
            &pkcs8,
            KeyType::EcP256,
            &Subject { common_name: "shop.example.com", sans: &sans, organization: "Example", org_unit: "", locality: "Muscat", state: "", country: "OM" },
        )
        .unwrap();
        assert!(pem.contains("BEGIN CERTIFICATE REQUEST"));
        let der = &pem_blocks(&pem)[0].der;
        let (_, csr) = x509_parser::certification_request::X509CertificationRequest::from_der(der).unwrap();
        assert!(csr.certification_request_info.subject.to_string().contains("shop.example.com"));
    }

    #[test]
    fn reads_pkcs7_and_zip() {
        let pkcs8 = generate_key(KeyType::EcP256).unwrap();
        let a = self_signed(&pkcs8, KeyType::EcP256, "a.test");
        let b = self_signed(&pkcs8, KeyType::EcP256, "b.test");
        let mut certs = a.clone();
        certs.extend(&b);
        let signed = [der(0x02, &[1]), der(0x31, &[]), der(0x30, &der(0x06, &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01])), der(0xA0, &certs), der(0x31, &[])].concat();
        let ci = der(0x30, &[der(0x06, &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02]), der(0xA0, &der(0x30, &signed))].concat());
        assert_eq!(pkcs7_certs(&ci).unwrap(), vec![a.clone(), b]);

        let zip = make_zip(&[("certs/site.crt", &a, false), ("site.key", b"KEYDATA", true)]);
        let entries = unzip(&zip).unwrap();
        assert_eq!(entries[0], ("certs/site.crt".to_string(), a));
        assert_eq!(entries[1], ("site.key".to_string(), b"KEYDATA".to_vec()));
    }

    fn make_zip(files: &[(&str, &[u8], bool)]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central = Vec::new();
        for (name, data, deflate) in files {
            let body = if *deflate { miniz_oxide::deflate::compress_to_vec(data, 6) } else { data.to_vec() };
            let offset = out.len() as u32;
            let method: u16 = if *deflate { 8 } else { 0 };
            out.extend(0x0403_4b50u32.to_le_bytes());
            out.extend([20, 0, 0, 0]);
            out.extend(method.to_le_bytes());
            out.extend([0; 8]);
            out.extend((body.len() as u32).to_le_bytes());
            out.extend((data.len() as u32).to_le_bytes());
            out.extend((name.len() as u16).to_le_bytes());
            out.extend([0, 0]);
            out.extend(name.as_bytes());
            out.extend(&body);
            central.extend(0x0201_4b50u32.to_le_bytes());
            central.extend([20, 0, 20, 0, 0, 0]);
            central.extend(method.to_le_bytes());
            central.extend([0; 8]);
            central.extend((body.len() as u32).to_le_bytes());
            central.extend((data.len() as u32).to_le_bytes());
            central.extend((name.len() as u16).to_le_bytes());
            central.extend([0; 12]);
            central.extend(offset.to_le_bytes());
            central.extend(name.as_bytes());
        }
        let cd_offset = out.len() as u32;
        out.extend(&central);
        out.extend(0x0605_4b50u32.to_le_bytes());
        out.extend([0; 4]);
        out.extend((files.len() as u16).to_le_bytes());
        out.extend((files.len() as u16).to_le_bytes());
        out.extend((central.len() as u32).to_le_bytes());
        out.extend(cd_offset.to_le_bytes());
        out.extend([0, 0]);
        out
    }
}
