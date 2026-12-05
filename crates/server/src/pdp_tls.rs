//! Keeps the `[pdp]` TLS files current: they are read at startup and again
//! every [`RELOAD_INTERVAL`], so a short-lived client certificate (an
//! X.509-SVID lasts about an hour) is replaced before it expires. A read or
//! parse that fails keeps the client the PDP connection already has.

use std::path::PathBuf;
use std::time::Duration;

use visado_authzen::{HttpPdp, PdpTls};

/// How often the files are read again.
pub const RELOAD_INTERVAL: Duration = Duration::from_secs(30);

/// The `[pdp]` TLS files, resolved against the configuration file.
#[derive(Debug, Clone)]
pub struct PdpTlsFiles {
    pub ca: Option<PathBuf>,
    /// The client certificate and its key.
    pub identity: Option<(PathBuf, PathBuf)>,
}

impl PdpTlsFiles {
    /// Reads the files into the form [`HttpPdp`] takes.
    pub fn read(&self) -> Result<PdpTls, String> {
        let read =
            |path: &PathBuf| std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()));
        let identity_pem = match &self.identity {
            Some((cert, key)) => {
                let mut pem = read(cert)?;
                if !pem.ends_with(b"\n") {
                    pem.push(b'\n');
                }
                pem.extend(read(key)?);
                Some(pem)
            }
            None => None,
        };
        Ok(PdpTls {
            ca_pem: self.ca.as_ref().map(read).transpose()?,
            identity_pem,
        })
    }

    /// Re-reads the files every [`RELOAD_INTERVAL`] and gives `pdp` (and so
    /// every clone of it) the new contents when they change.
    pub fn spawn_reload(self, pdp: HttpPdp, mut current: PdpTls) {
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(RELOAD_INTERVAL).await;
                current = self.reload(&pdp, current);
            }
        });
    }

    /// One reload step; returns what the PDP client now uses.
    fn reload(&self, pdp: &HttpPdp, current: PdpTls) -> PdpTls {
        let next = match self.read() {
            Ok(next) if next == current => return current,
            Ok(next) => next,
            Err(e) => {
                tracing::warn!(error = %e, files = ?self, "pdp tls files could not be read; keeping the current ones");
                return current;
            }
        };
        match pdp.reload_tls(&next) {
            Ok(()) => {
                tracing::info!("pdp tls files changed; new connections use them");
                next
            }
            Err(e) => {
                tracing::warn!(error = %e, files = ?self, "pdp tls files do not parse; keeping the current ones");
                current
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;
    use rcgen::{CertificateParams, KeyPair};
    use visado_authzen::HttpPdp;

    use super::PdpTlsFiles;

    fn pem(label: &str, der: &[u8]) -> String {
        let encoded = STANDARD.encode(der);
        let lines: Vec<&str> = encoded
            .as_bytes()
            .chunks(64)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect();
        format!(
            "-----BEGIN {label}-----\n{}\n-----END {label}-----",
            lines.join("\n")
        )
    }

    /// A self-signed certificate and its key, as PEM without a final newline.
    fn identity() -> (String, String) {
        let key = KeyPair::generate().unwrap();
        let cert = CertificateParams::new(vec!["visado".to_owned()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        (
            pem("CERTIFICATE", cert.der()),
            pem("PRIVATE KEY", &key.serialize_der()),
        )
    }

    fn files(dir: &std::path::Path) -> PdpTlsFiles {
        PdpTlsFiles {
            ca: None,
            identity: Some((dir.join("cert.pem"), dir.join("key.pem"))),
        }
    }

    fn write(dir: &std::path::Path, cert: &str, key: &str) {
        std::fs::write(dir.join("cert.pem"), cert).unwrap();
        std::fs::write(dir.join("key.pem"), key).unwrap();
    }

    #[test]
    fn reload_takes_new_files_and_keeps_the_current_ones_on_a_bad_read() {
        let dir = std::env::temp_dir().join(format!("visado-pdp-tls-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let files = files(&dir);
        let (cert, key) = identity();
        write(&dir, &cert, &key);
        let first = files.read().unwrap();
        // The certificate file has no final newline; the key starts a line.
        let joined = first.identity_pem.clone().unwrap();
        assert!(
            String::from_utf8(joined)
                .unwrap()
                .contains("-----\n-----BEGIN PRIVATE KEY")
        );

        let pdp = HttpPdp::new("https://localhost/e", Duration::from_secs(1))
            .unwrap()
            .with_tls(&first)
            .unwrap();
        assert_eq!(files.reload(&pdp, first.clone()), first);

        write(&dir, &cert, "not a key");
        assert_eq!(files.reload(&pdp, first.clone()), first);

        std::fs::remove_file(dir.join("key.pem")).unwrap();
        assert_eq!(files.reload(&pdp, first.clone()), first);

        let (cert, key) = identity();
        write(&dir, &cert, &key);
        let second = files.reload(&pdp, first.clone());
        assert_ne!(second, first);
        assert_eq!(second, files.read().unwrap());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
