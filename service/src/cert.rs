// SPDX-License-Identifier: GPL-2.0-only
//! The certificate we show others, made here and signed by itself. Nobody checks who signed it: AWDL peers
//! meet for the first time, and what lets a file in is the person at the screen.

use std::fs;
use std::path::Path;
use std::time::{Duration, SystemTime};

use rcgen::{CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

use crate::names::dns_label;
use crate::util::unix_time;
use crate::{Error, Result};

const DAY: Duration = Duration::from_secs(86_400);
const GOOD_FOR: Duration = Duration::from_secs(365 * 86_400);

pub struct Cert {
    pub chain: Vec<CertificateDer<'static>>,
    pub key: PrivateKeyDer<'static>,
}

impl Clone for Cert {
    fn clone(&self) -> Self {
        Cert { chain: self.chain.clone(), key: self.key.clone_key() }
    }
}

fn unusable(e: impl std::fmt::Display) -> Error {
    Error::bad(format!("the certificate is unusable: {e}"))
}

impl Cert {
    /// A new one, kept nowhere
    pub fn make(name: &str) -> Result<Cert> {
        let (cert, key) = make(name)?;
        Self::parse(cert.as_bytes(), key.as_bytes())
    }

    /// The one in `dir` (cert.pem and key.pem), or a new one put there: also when it cannot be read, or
    /// `renew` is set and it runs out within the month. Without `renew` it stays the same for good, for
    /// others that remember it.
    pub fn load(dir: &Path, name: &str, renew: bool) -> Result<Cert> {
        let (cert_path, key_path) = (dir.join("cert.pem"), dir.join("key.pem"));
        let age = fs::metadata(&cert_path).and_then(|m| m.modified()).ok()
            .map(|t| SystemTime::now().duration_since(t).unwrap_or_default());
        if age.is_some_and(|a| !renew || a < GOOD_FOR - 30 * DAY) {
            match fs::read(&cert_path).and_then(|c| Ok((c, fs::read(&key_path)?))).map_err(Error::from)
                .and_then(|(c, k)| Self::parse(&c, &k)) {
                Ok(cert) => return Ok(cert),
                Err(e) => log::warn!("{}: {e}: making a new one", dir.display()),
            }
        }
        let (cert, key) = make(name)?;
        fs::create_dir_all(dir)?;
        // The key first: a certificate without its key would be taken for a good one next time
        let _ = fs::remove_file(&cert_path);
        write_private(&key_path, key.as_bytes())?;
        fs::write(&cert_path, &cert)?;
        Self::parse(cert.as_bytes(), key.as_bytes())
    }

    /// Both as PEM
    pub fn parse(cert: &[u8], key: &[u8]) -> Result<Cert> {
        let chain = CertificateDer::pem_slice_iter(cert).collect::<Result<Vec<_>, _>>().map_err(unusable)?;
        let key = PrivateKeyDer::from_pem_slice(key).map_err(unusable)?;
        let signer = rustls::crypto::ring::sign::any_supported_type(&key).map_err(unusable)?;
        // Do the two belong together?
        rustls::sign::CertifiedKey::new(chain.clone(), signer).keys_match().map_err(unusable)?;
        Ok(Cert { chain, key })
    }
}

/// Certificate and key as PEM: P-256, for our name in the local domain
fn make(name: &str) -> Result<(String, String)> {
    let label = Some(dns_label(name)).filter(|l| l.is_ascii()).unwrap_or_else(|| "aurora-awdl".into());
    let mut p = CertificateParams::new(vec![format!("{label}.local")]).map_err(unusable)?;
    p.distinguished_name = rcgen::DistinguishedName::new();
    p.distinguished_name.push(DnType::CommonName, label);
    p.is_ca = IsCa::ExplicitNoCa;
    p.key_usages = vec![KeyUsagePurpose::DigitalSignature, KeyUsagePurpose::KeyEncipherment];
    p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth, ExtendedKeyUsagePurpose::ClientAuth];
    // From yesterday on: another device's clock may be behind ours
    p.not_before = rcgen::date_time_ymd(1970, 1, 1) + Duration::from_secs(unix_time() as u64) - DAY;
    p.not_after = p.not_before + GOOD_FOR;
    let key = KeyPair::generate().map_err(unusable)?;
    Ok((p.self_signed(&key).map_err(unusable)?.pem(), key.serialize_pem()))
}

/// A file nobody else can read, from its first moment on
pub fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    let _ = fs::remove_file(path);
    let mut new = fs::OpenOptions::new();
    new.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut new, 0o600);
    std::io::Write::write_all(&mut new.open(path)?, data)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn made_kept_and_renewed() {
        let dir = std::env::temp_dir().join(format!("awdl-cert-{}", crate::util::token_hex(6)));
        let first = Cert::load(&dir, "Nick’s MacBook", true).unwrap();
        assert_eq!(Cert::load(&dir, "another", true).unwrap().chain, first.chain);
        #[cfg(unix)]
        assert_eq!(std::os::unix::fs::PermissionsExt::mode(&fs::metadata(dir.join("key.pem")).unwrap().permissions()) & 0o777, 0o600);
        let old = fs::File::options().write(true).open(dir.join("cert.pem")).unwrap();
        old.set_modified(SystemTime::now() - 340 * DAY).unwrap();
        assert_eq!(Cert::load(&dir, "x", false).unwrap().chain, first.chain);
        let second = Cert::load(&dir, "x", true).unwrap();
        assert_ne!(second.chain, first.chain);
        // The key of another one
        let (_, key) = make("y").unwrap();
        fs::write(dir.join("key.pem"), key).unwrap();
        assert_ne!(Cert::load(&dir, "x", false).unwrap().chain, second.chain);
        fs::remove_dir_all(&dir).unwrap();
    }
}
