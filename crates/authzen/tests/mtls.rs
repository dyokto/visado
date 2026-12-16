//! `HttpPdp` over mutual TLS, against a PDP that requires a client
//! certificate from its own CA.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use visado_authzen::{Action, Entity, EvaluationRequest, HttpPdp, Pdp, PdpError, PdpTls};

fn pem(label: &str, der: &[u8]) -> Vec<u8> {
    let mut out = format!("-----BEGIN {label}-----\n");
    for line in STANDARD.encode(der).as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).unwrap());
        out.push('\n');
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    out.into_bytes()
}

struct Ca {
    der: Vec<u8>,
    issuer: Issuer<'static, KeyPair>,
}

impl Ca {
    fn new() -> Self {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let cert = params.self_signed(&key).unwrap();
        Self {
            der: cert.der().to_vec(),
            issuer: Issuer::new(params, key),
        }
    }

    fn pem(&self) -> Vec<u8> {
        pem("CERTIFICATE", &self.der)
    }

    /// A certificate for `name` and its key, as DER.
    fn issue_der(&self, name: &str) -> (Vec<u8>, Vec<u8>) {
        let key = KeyPair::generate().unwrap();
        let cert = CertificateParams::new(vec![name.to_owned()])
            .unwrap()
            .signed_by(&key, &self.issuer)
            .unwrap();
        (cert.der().to_vec(), key.serialize_der())
    }

    /// A client identity as reqwest reads it: certificate, then key.
    fn identity(&self, name: &str) -> Vec<u8> {
        let (cert, key) = self.issue_der(name);
        let mut out = pem("CERTIFICATE", &cert);
        out.extend(pem("PRIVATE KEY", &key));
        out
    }
}

/// Serves `{"decision":true}` over TLS on a loopback port, requiring a client
/// certificate from `client_ca`. Returns the endpoint URL.
fn serve_pdp(server_ca: &Ca, client_ca: &Ca) -> String {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let _ = rustls::crypto::CryptoProvider::install_default((*provider).clone());
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from(client_ca.der.clone()))
        .unwrap();
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::clone(&provider),
    )
    .build()
    .unwrap();
    let (cert, key) = server_ca.issue_der("localhost");
    let config = Arc::new(
        rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(
                vec![CertificateDer::from(cert)],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key)),
            )
            .unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for tcp in listener.incoming().flatten() {
            let config = Arc::clone(&config);
            std::thread::spawn(move || {
                let conn = rustls::ServerConnection::new(config).unwrap();
                let mut tls = rustls::StreamOwned::new(conn, tcp);
                let _ = answer(&mut tls);
            });
        }
    });
    format!("https://localhost:{port}/access/v1/evaluation")
}

/// Reads one HTTP/1.1 request and answers it.
fn answer(stream: &mut (impl Read + Write)) -> std::io::Result<()> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        if stream.read(&mut byte)? == 0 {
            return Ok(());
        }
        buf.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&buf).to_ascii_lowercase();
    let len: usize = head
        .lines()
        .find_map(|l| l.strip_prefix("content-length:"))
        .map_or(0, |v| v.trim().parse().unwrap());
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body)?;
    let reply = br#"{"decision":true}"#;
    write!(
        stream,
        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        reply.len()
    )?;
    stream.write_all(reply)?;
    stream.flush()
}

fn request() -> EvaluationRequest {
    EvaluationRequest::for_agent(
        "spiffe://td.example/agent",
        Some(Entity::new("user", "alice")),
        Entity::new("tool", "read_file"),
        Action::new("call"),
    )
}

fn pdp(endpoint: &str, tls: &PdpTls) -> HttpPdp {
    HttpPdp::new(endpoint, Duration::from_secs(5))
        .unwrap()
        .with_tls(tls)
        .unwrap()
}

#[tokio::test]
async fn presents_the_client_certificate() {
    let (server_ca, client_ca) = (Ca::new(), Ca::new());
    let endpoint = serve_pdp(&server_ca, &client_ca);
    let tls = PdpTls {
        ca_pem: Some(server_ca.pem()),
        identity_pem: Some(client_ca.identity("visado")),
    };
    let decision = pdp(&endpoint, &tls)
        .evaluate(&request(), "r1")
        .await
        .unwrap();
    assert!(decision.allowed);
}

#[tokio::test]
async fn no_client_certificate_is_a_failure() {
    let (server_ca, client_ca) = (Ca::new(), Ca::new());
    let endpoint = serve_pdp(&server_ca, &client_ca);
    let tls = PdpTls {
        ca_pem: Some(server_ca.pem()),
        identity_pem: None,
    };
    let err = pdp(&endpoint, &tls)
        .evaluate(&request(), "r1")
        .await
        .unwrap_err();
    assert!(matches!(err, PdpError::Unavailable(_)), "{err:?}");
}

#[tokio::test]
async fn the_pdp_certificate_must_chain_to_the_ca_file() {
    let (server_ca, client_ca) = (Ca::new(), Ca::new());
    let endpoint = serve_pdp(&server_ca, &client_ca);
    for ca in [None, Some(Ca::new().pem())] {
        let tls = PdpTls {
            ca_pem: ca,
            identity_pem: Some(client_ca.identity("visado")),
        };
        let err = pdp(&endpoint, &tls)
            .evaluate(&request(), "r1")
            .await
            .unwrap_err();
        assert!(matches!(err, PdpError::Unavailable(_)), "{err:?}");
    }
}

#[tokio::test]
async fn reload_replaces_the_client_certificate_for_every_clone() {
    let (server_ca, client_ca) = (Ca::new(), Ca::new());
    let endpoint = serve_pdp(&server_ca, &client_ca);
    let wrong = PdpTls {
        ca_pem: Some(server_ca.pem()),
        identity_pem: Some(Ca::new().identity("visado")),
    };
    let pdp = pdp(&endpoint, &wrong);
    let gate = pdp.clone();
    assert!(gate.evaluate(&request(), "r1").await.is_err());

    let right = PdpTls {
        ca_pem: Some(server_ca.pem()),
        identity_pem: Some(client_ca.identity("visado")),
    };
    pdp.reload_tls(&right).unwrap();
    assert!(gate.evaluate(&request(), "r2").await.unwrap().allowed);

    // A file that does not parse keeps the current settings.
    let broken = PdpTls {
        ca_pem: Some(server_ca.pem()),
        identity_pem: Some(b"not pem".to_vec()),
    };
    assert!(pdp.reload_tls(&broken).is_err());
    assert!(gate.evaluate(&request(), "r3").await.unwrap().allowed);
}

#[test]
fn a_ca_file_without_certificates_is_refused() {
    let tls = PdpTls {
        ca_pem: Some(b"# empty\n".to_vec()),
        identity_pem: None,
    };
    let err = HttpPdp::new("https://localhost/x", Duration::from_secs(1))
        .unwrap()
        .with_tls(&tls)
        .unwrap_err();
    assert!(matches!(err, PdpError::Unavailable(_)), "{err:?}");
}

#[test]
fn a_key_that_does_not_match_names_the_cause() {
    let ca = Ca::new();
    let (cert, _) = ca.issue_der("visado");
    let (_, other_key) = ca.issue_der("visado");
    let mut identity = pem("CERTIFICATE", &cert);
    identity.extend(pem("PRIVATE KEY", &other_key));
    let tls = PdpTls {
        ca_pem: Some(ca.pem()),
        identity_pem: Some(identity),
    };
    let Err(PdpError::Unavailable(message)) =
        HttpPdp::new_with_tls("https://localhost/x", Duration::from_secs(1), &tls)
    else {
        panic!("a mismatched key must not build a client");
    };
    assert!(message.len() > "pdp tls: builder error".len(), "{message}");
}
