use anyhow::{anyhow, Result};
use rcgen::{Certificate, CertificateParams};
use rustls::{
    pki_types::CertificateDer, pki_types::PrivateKeyDer, ClientConfig, RootCertStore, ServerConfig,
};
use rustls_pemfile::{certs, pkcs8_private_keys};
use std::fs::File;
use std::io::BufReader;
use std::path::Path;
use std::sync::Arc;

pub fn load_server_config(cert_path: &Path, key_path: &Path) -> Result<Arc<ServerConfig>> {
    let certs = load_certs(cert_path)?;
    let key = load_private_key(key_path)?;
    let config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    Ok(Arc::new(config))
}

pub fn load_client_config(ca_cert: Option<&Path>) -> Result<Arc<ClientConfig>> {
    let mut roots = RootCertStore::empty();
    if let Some(path) = ca_cert {
        let certs = load_certs(path)?;
        for cert in certs {
            roots.add(cert)?;
        }
    } else {
        let native = rustls_native_certs::load_native_certs()
            .map_err(|err| anyhow!("failed to load native certs: {err}"))?;
        for cert in native {
            roots.add(cert)?;
        }
    }
    let config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

pub fn generate_self_signed(cert_path: &Path, key_path: &Path) -> Result<()> {
    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "pop3-portal");
    params
        .subject_alt_names
        .push(rcgen::SanType::DnsName("localhost".into()));
    params
        .subject_alt_names
        .push(rcgen::SanType::DnsName("pop3-portal".into()));
    params
        .subject_alt_names
        .push(rcgen::SanType::IpAddress("127.0.0.1".parse()?));
    params
        .subject_alt_names
        .push(rcgen::SanType::IpAddress("::1".parse()?));
    let cert = Certificate::from_params(params)?;
    std::fs::write(cert_path, cert.serialize_pem()?)?;
    std::fs::write(key_path, cert.serialize_private_key_pem())?;
    Ok(())
}

fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let file = File::open(path)?;
    let mut reader = BufReader::new(file);
    let certs = certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| anyhow!("failed to read certs"))?;
    Ok(certs)
}

fn load_private_key(path: &Path) -> Result<PrivateKeyDer<'static>> {
    let file = File::open(path)?;
    let mut reader = BufReader::new(file);
    let keys = pkcs8_private_keys(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| anyhow!("failed to read private key"))?;
    keys.into_iter()
        .next()
        .ok_or_else(|| anyhow!("no private key found"))
}
