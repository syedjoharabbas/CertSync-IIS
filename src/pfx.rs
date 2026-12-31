use crate::iis::CertInfo;
use p12_keystore::{
    Certificate, EncryptionAlgorithm, KeyStore, KeyStoreEntry, MacAlgorithm, Pkcs12ImportPolicy, PrivateKey,
    PrivateKeyChain,
};
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::*;

pub fn thumbprint(der: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, der)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect()
}

pub fn cert_info(der: &[u8]) -> Result<CertInfo, String> {
    let (_, cert) = parse_x509_certificate(der).map_err(|e| format!("invalid certificate: {e}"))?;
    let mut names: Vec<String> = Vec::new();
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for n in &san.value.general_names {
            if let GeneralName::DNSName(d) = n
                && !names.iter().any(|x| x.eq_ignore_ascii_case(d)) {
                    names.push(d.to_string());
                }
        }
    }
    if let Some(cn) = cert.subject().iter_common_name().next().and_then(|a| a.as_str().ok())
        && cn.contains('.') && !cn.contains(' ') && !names.iter().any(|x| x.eq_ignore_ascii_case(cn)) {
            names.push(cn.to_string());
        }
    Ok(CertInfo {
        thumbprint: thumbprint(der),
        subject: cert.subject().to_string(),
        issuer: cert.issuer().to_string(),
        friendly_name: String::new(),
        dns_names: names,
        not_before: cert.validity().not_before.timestamp(),
        not_after: cert.validity().not_after.timestamp(),
        has_private_key: false,
        store: String::new(),
    })
}

/// Reads the leaf certificate (the one with a private key) from a PFX.
pub fn inspect(data: &[u8], password: &str) -> Result<CertInfo, String> {
    let ks = KeyStore::from_pkcs12(data, password, Pkcs12ImportPolicy::Strict)
        .map_err(|e| format!("cannot open PFX (wrong password?): {e}"))?;
    let (_, chain) = ks.private_key_chain().ok_or("PFX has no certificate with a private key")?;
    let leaf = chain.certs().first().ok_or("PFX private key has no certificate")?;
    let mut info = cert_info(leaf.as_der())?;
    info.has_private_key = true;
    Ok(info)
}

/// Builds a PFX with 3DES/SHA1 so Windows Server 2012 R2 and 2016 can import it too.
pub fn build(key_pkcs8: &[u8], chain_der: &[Vec<u8>], password: &str) -> Result<Vec<u8>, String> {
    let certs = chain_der
        .iter()
        .map(|d| Certificate::from_der(d).map_err(|e| format!("bad certificate in chain: {e}")))
        .collect::<Result<Vec<_>, _>>()?;
    let leaf = chain_der.first().ok_or("empty certificate chain")?;
    let key = PrivateKey::from_der(key_pkcs8).map_err(|e| format!("bad private key: {e}"))?;
    let local_id = ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, leaf).as_ref().to_vec();
    let mut ks = KeyStore::new();
    ks.add_entry("certsync", KeyStoreEntry::PrivateKeyChain(PrivateKeyChain::new(local_id, key, certs)));
    ks.writer(password)
        .encryption_algorithm(EncryptionAlgorithm::PbeWithShaAnd3KeyTripleDesCbc)
        .mac_algorithm(MacAlgorithm::HmacSha1)
        .write()
        .map_err(|e| format!("cannot write PFX: {e}"))
}

pub fn pem(label: &str, der: &[u8]) -> String {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

/// A PFX as the PEM files Linux software expects; `chain` holds the intermediates without the self-signed root.
pub struct PemParts {
    pub key: String,
    pub leaf: String,
    pub chain: String,
}

impl PemParts {
    pub fn full_chain(&self) -> String {
        format!("{}{}", self.leaf, self.chain)
    }
}

pub fn pem_parts(data: &[u8], password: &str) -> Result<PemParts, String> {
    let ks = KeyStore::from_pkcs12(data, password, Pkcs12ImportPolicy::Strict)
        .map_err(|e| format!("cannot open PFX (wrong password?): {e}"))?;
    let (_, chain) = ks.private_key_chain().ok_or("PFX has no certificate with a private key")?;
    let (leaf, rest) = chain.certs().split_first().ok_or("PFX private key has no certificate")?;
    Ok(PemParts {
        key: pem("PRIVATE KEY", chain.key().as_der()),
        leaf: pem("CERTIFICATE", leaf.as_der()),
        chain: rest.iter().filter(|c| c.subject() != c.issuer()).map(|c| pem("CERTIFICATE", c.as_der())).collect(),
    })
}

pub fn pem_to_der_chain(pem: &str) -> Vec<Vec<u8>> {
    use base64::Engine;
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut inside = false;
    for line in pem.lines() {
        let line = line.trim();
        if line == "-----BEGIN CERTIFICATE-----" {
            inside = true;
            cur.clear();
        } else if line == "-----END CERTIFICATE-----" {
            inside = false;
            if let Ok(der) = base64::engine::general_purpose::STANDARD.decode(&cur) {
                out.push(der);
            }
        } else if inside {
            cur.push_str(line);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_and_inspect_round_trip() {
        let key = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec!["app.example.com".to_string(), "*.example.com".to_string()]).unwrap();
        let cert = params.self_signed(&key).unwrap();
        let der = cert.der().to_vec();
        let pfx = build(&key.serialize_der(), std::slice::from_ref(&der), "pw").unwrap();
        let info = inspect(&pfx, "pw").unwrap();
        assert_eq!(info.thumbprint, thumbprint(&der));
        assert!(info.dns_names.contains(&"app.example.com".to_string()));
        assert!(info.dns_names.contains(&"*.example.com".to_string()));
        assert!(info.has_private_key);
        assert!(inspect(&pfx, "wrong").is_err());
    }

    #[cfg(windows)]
    #[test]
    fn windows_can_import_built_pfx() {
        let ec = crate::keys::generate_key(crate::keys::KeyType::EcP256).unwrap();
        let rsa = crate::keys::generate_key(crate::keys::KeyType::Rsa(2048)).unwrap();
        for (i, (pkcs8, alg)) in [(ec, &rcgen::PKCS_ECDSA_P256_SHA256), (rsa, &rcgen::PKCS_RSA_SHA256)].into_iter().enumerate() {
            assert_windows_import(&pkcs8, alg, i);
        }
    }

    #[cfg(windows)]
    fn assert_windows_import(pkcs8: &[u8], alg: &'static rcgen::SignatureAlgorithm, n: usize) {
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let issuer = rcgen::Issuer::new(ca_params, ca_key);
        let key = rcgen::KeyPair::from_pkcs8_der_and_sign_algo(&pkcs8.to_vec().into(), alg).unwrap();
        let cert = rcgen::CertificateParams::new(vec!["import.test".to_string()]).unwrap().signed_by(&key, &issuer).unwrap();
        let der = cert.der().to_vec();
        let path = std::env::temp_dir().join(format!("certsync-test-{}-{n}.pfx", std::process::id()));
        std::fs::write(&path, build(pkcs8, &[der.clone(), ca.der().to_vec()], "p@ss").unwrap()).unwrap();
        let script = format!(
            "$c = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2Collection; \
             $c.Import('{}', 'p@ss', [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::EphemeralKeySet); \
             $m = $c | Where-Object {{ $_.Thumbprint -eq '{}' }}; \"$($m.Thumbprint)|$($m.HasPrivateKey)|$($c.Count)\"",
            path.display(),
            thumbprint(&der)
        );
        let out = std::process::Command::new("powershell.exe").args(["-NoProfile", "-Command", &script]).output().unwrap();
        let _ = std::fs::remove_file(&path);
        let text = String::from_utf8_lossy(&out.stdout);
        assert_eq!(text.trim(), format!("{}|True|2", thumbprint(&der)), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    }

    #[test]
    fn pem_parts_split_key_leaf_and_intermediates() {
        let root_key = rcgen::KeyPair::generate().unwrap();
        let mut root_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        root_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        root_params.distinguished_name.push(rcgen::DnType::CommonName, "Test Root");
        let root = root_params.self_signed(&root_key).unwrap();
        let root_issuer = rcgen::Issuer::new(root_params, root_key);
        let int_key = rcgen::KeyPair::generate().unwrap();
        let mut int_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        int_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        int_params.distinguished_name.push(rcgen::DnType::CommonName, "Test Intermediate");
        let int = int_params.signed_by(&int_key, &root_issuer).unwrap();
        let int_issuer = rcgen::Issuer::new(int_params, int_key);
        let key = rcgen::KeyPair::generate().unwrap();
        let mut leaf_params = rcgen::CertificateParams::new(vec!["app.example.test".to_string()]).unwrap();
        leaf_params.distinguished_name.push(rcgen::DnType::CommonName, "app.example.test");
        let leaf = leaf_params.signed_by(&key, &int_issuer).unwrap();
        let pfx = build(&key.serialize_der(), &[leaf.der().to_vec(), int.der().to_vec(), root.der().to_vec()], "pw").unwrap();

        let parts = pem_parts(&pfx, "pw").unwrap();
        assert_eq!(pem_to_der_chain(&parts.leaf), vec![leaf.der().to_vec()]);
        assert_eq!(pem_to_der_chain(&parts.chain), vec![int.der().to_vec()]);
        assert_eq!(pem_to_der_chain(&parts.full_chain()), vec![leaf.der().to_vec(), int.der().to_vec()]);
        assert!(parts.key.starts_with("-----BEGIN PRIVATE KEY-----\n"));
        let blocks = crate::keys::pem_blocks(&parts.key);
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].der, key.serialize_der());
        assert!(pem_parts(&pfx, "wrong").is_err());
    }

    #[test]
    fn pem_chain_is_split() {
        let key = rcgen::KeyPair::generate().unwrap();
        let a = rcgen::CertificateParams::new(vec!["a.test".to_string()]).unwrap().self_signed(&key).unwrap();
        let b = rcgen::CertificateParams::new(vec!["b.test".to_string()]).unwrap().self_signed(&key).unwrap();
        let pem = format!("{}\n{}", a.pem(), b.pem());
        let chain = pem_to_der_chain(&pem);
        assert_eq!(chain, vec![a.der().to_vec(), b.der().to_vec()]);
    }
}
