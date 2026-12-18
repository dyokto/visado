//! Keeps the trusted issuer keys current. Key files are read at startup and
//! again every [`FILE_RELOAD`]. A SPIFFE bundle endpoint (SPIFFE
//! Federation §4) is fetched every `spiffe_refresh_hint` seconds, or every
//! `[key_fetch] refresh` when the bundle has none; an OAuth issuer's
//! `jwks_uri` every `refresh`. A file or response that does not read keeps
//! the keys held, so a bad document never takes trust away.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use jsonwebtoken::jwk::{JwkSet, ThumbprintHash};
use visado_authzen::PdpTls;
use visado_credentials::{JwtBundle, OAuthIssuer, WitIssuer};
use wimsey_jose::VerifyingKey;

use crate::pdp_tls::PdpTlsFiles;

/// How often key files are read again.
pub const FILE_RELOAD: Duration = Duration::from_secs(30);

/// The wait before fetching again when a fetch fails and no key is held
/// yet. Once keys are held, a failed fetch waits for the next interval
/// (SPIFFE Federation §6.2).
const RETRY: Duration = Duration::from_secs(10);

/// The shortest interval taken from `spiffe_refresh_hint`, so a hint of
/// zero cannot make visado poll the endpoint without pause.
pub const MIN_REFRESH_HINT: u64 = 30;

/// The longest interval taken from `spiffe_refresh_hint`: a day.
pub const MAX_REFRESH_HINT: u64 = 86_400;

/// The largest key file or response read, in bytes.
const MAX_DOCUMENT: usize = 1024 * 1024;

/// The most redirects followed from a configured URL.
const MAX_REDIRECTS: usize = 3;

/// Whose keys a source holds.
pub enum Keys {
    /// `[[jwt_svid.trust_bundles]]`: a SPIFFE trust bundle (SPIFFE Trust
    /// Domain and Bundle §4), whose `jwt-svid` keys are used.
    Spiffe(JwtBundle),
    /// `[[oauth_issuers]]`: a JWK set. A key that is also a chain trust
    /// anchor key (`anchors`, by RFC 7638 thumbprint) is refused.
    OAuth {
        issuer: OAuthIssuer,
        anchors: Arc<BTreeMap<String, String>>,
    },
    /// `[[wit_issuers]]` `jwks_file`, used with the issuer's `keys`.
    Wit {
        issuer: WitIssuer,
        fixed: Vec<(String, VerifyingKey)>,
    },
}

/// Where a source's document comes from.
#[derive(Debug, Clone)]
pub enum Origin {
    File(PathBuf),
    /// An `https` (or loopback `http`) URL from the configuration, never
    /// from a token.
    Url(String),
}

impl std::fmt::Display for Origin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::File(path) => write!(f, "{}", path.display()),
            Self::Url(url) => f.write_str(&crate::config::url_origin(url)),
        }
    }
}

/// One set of keys and where to read it.
pub struct Source {
    pub keys: Keys,
    pub origin: Origin,
}

/// Every source and what fetching needs.
pub struct TrustRefresh {
    pub sources: Vec<Source>,
    /// The interval for a URL whose document has no refresh hint.
    pub refresh: Duration,
    pub timeout: Duration,
    /// `[key_fetch]` TLS files, read again before each fetch so a renewed
    /// client certificate is used.
    pub tls: Option<PdpTlsFiles>,
}

impl Keys {
    /// The configuration entry, for errors and logs.
    fn name(&self) -> String {
        match self {
            Self::Spiffe(bundle) => format!("jwt_svid.trust_bundles {}", bundle.trust_domain()),
            Self::OAuth { issuer, .. } => format!("oauth_issuers {}", issuer.issuer()),
            Self::Wit { issuer, .. } => format!("wit_issuers {}", issuer.trust_domain()),
        }
    }

    /// Reads `document` and, only if all of it reads, replaces the keys.
    /// Returns the bundle's `spiffe_refresh_hint`, if any.
    fn apply(&self, document: &[u8]) -> Result<Option<u64>, String> {
        match self {
            Self::Spiffe(bundle) => {
                let value: serde_json::Value =
                    serde_json::from_slice(document).map_err(|e| e.to_string())?;
                bundle.set_spiffe_bundle(&value)?;
                Ok(value
                    .get("spiffe_refresh_hint")
                    .and_then(serde_json::Value::as_u64))
            }
            Self::OAuth { issuer, anchors } => {
                let jwks: JwkSet = serde_json::from_slice(document).map_err(|e| e.to_string())?;
                check_oauth_keys(&jwks, anchors)?;
                issuer.set_keys(jwks);
                Ok(None)
            }
            Self::Wit { issuer, fixed } => {
                let set: crate::config::JwkSet =
                    serde_json::from_slice(document).map_err(|e| e.to_string())?;
                // The file's keys go in last, so on a repeated kid the file
                // wins, as it did before keys were refreshed.
                let mut keys = fixed.clone();
                keys.extend(set.verifying_keys()?);
                issuer.set_keys(keys);
                Ok(None)
            }
        }
    }
}

/// An OAuth issuer's key set may be trusted: it has a key, every key has an
/// RFC 7638 thumbprint, and none is a chain trust anchor key, whose
/// delegation tokens would otherwise verify as access tokens.
fn check_oauth_keys(jwks: &JwkSet, anchors: &BTreeMap<String, String>) -> Result<(), String> {
    if jwks.keys.is_empty() {
        return Err("the JWK set has no keys".into());
    }
    for key in &jwks.keys {
        // A key that cannot be thumbprinted cannot be compared with the
        // anchors, so it is not trusted at all.
        let thumbprint = key
            .thumbprint(ThumbprintHash::SHA256)
            .map_err(|e| format!("a key has no RFC 7638 thumbprint: {e}"))?;
        if let Some(anchor) = anchors.get(&thumbprint) {
            return Err(format!(
                "a key is also the {anchor} trust anchor key; a delegation token it signs would verify as an access token, so the two need different keys"
            ));
        }
    }
    Ok(())
}

impl TrustRefresh {
    /// Reads every key file now, failing on the first that does not read,
    /// so a bad file stops startup.
    pub fn load_files(&self) -> Result<(), String> {
        for source in &self.sources {
            if let Origin::File(path) = &source.origin {
                read_file(path)
                    .and_then(|document| source.keys.apply(&document))
                    .map_err(|e| format!("{}: {}: {e}", source.keys.name(), path.display()))?;
            }
        }
        Ok(())
    }

    /// Whether any source is fetched over HTTP.
    pub fn fetches(&self) -> bool {
        self.sources
            .iter()
            .any(|s| matches!(s.origin, Origin::Url(_)))
    }

    /// Starts one task per source. Must be called inside the Tokio runtime.
    pub fn spawn(self) {
        let shared = Arc::new(self);
        for index in 0..shared.sources.len() {
            let shared = Arc::clone(&shared);
            tokio::spawn(async move {
                let source = &shared.sources[index];
                // A file was read at startup; a URL has not been fetched.
                let mut held = matches!(source.origin, Origin::File(_));
                if held {
                    tokio::time::sleep(FILE_RELOAD).await;
                }
                let mut last = None;
                // A failed fetch waits as long as the last good bundle asked.
                let mut hint = None;
                let mut since = std::time::Instant::now();
                loop {
                    let wait = match shared.refresh_one(source, &mut last).await {
                        Ok(new_hint) => {
                            held = true;
                            hint = new_hint;
                            since = std::time::Instant::now();
                            shared.next(&source.origin, hint)
                        }
                        Err(e) => {
                            tracing::warn!(
                                keys = source.keys.name(),
                                source = %source.origin,
                                error = %e,
                                held_for_secs = since.elapsed().as_secs(),
                                "trusted keys not refreshed; keeping the keys held"
                            );
                            let next = shared.next(&source.origin, hint);
                            if held { next } else { RETRY.min(next) }
                        }
                    };
                    tokio::time::sleep(wait).await;
                }
            });
        }
    }

    /// Reads or fetches one source and applies it. `last` is the document
    /// applied before, so a change can be logged.
    async fn refresh_one(
        &self,
        source: &Source,
        last: &mut Option<Vec<u8>>,
    ) -> Result<Option<u64>, String> {
        let document = match &source.origin {
            Origin::File(path) => read_file(path)?,
            Origin::Url(url) => {
                let tls = match &self.tls {
                    Some(files) => files.read()?,
                    None => PdpTls::default(),
                };
                fetch(&client(self.timeout, &tls)?, url).await?
            }
        };
        let hint = source.keys.apply(&document)?;
        if last.as_ref().is_some_and(|l| *l != document) {
            tracing::info!(keys = source.keys.name(), source = %source.origin, "trusted keys changed");
        } else {
            tracing::debug!(keys = source.keys.name(), source = %source.origin, "trusted keys refreshed");
        }
        *last = Some(document);
        Ok(hint)
    }

    /// The wait before the next read: [`FILE_RELOAD`] for a file; for a URL
    /// the refresh hint, bounded to [`MIN_REFRESH_HINT`] and
    /// [`MAX_REFRESH_HINT`], or `refresh` without one.
    fn next(&self, origin: &Origin, hint: Option<u64>) -> Duration {
        match (origin, hint) {
            (Origin::File(_), _) => FILE_RELOAD,
            (Origin::Url(_), Some(hint)) => {
                Duration::from_secs(hint.clamp(MIN_REFRESH_HINT, MAX_REFRESH_HINT))
            }
            (Origin::Url(_), None) => self.refresh,
        }
    }
}

fn read_file(path: &std::path::Path) -> Result<Vec<u8>, String> {
    use std::io::Read as _;
    let file = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let mut document = Vec::new();
    file.take(MAX_DOCUMENT as u64 + 1)
        .read_to_end(&mut document)
        .map_err(|e| e.to_string())?;
    if document.len() > MAX_DOCUMENT {
        return Err("larger than 1 MiB".into());
    }
    Ok(document)
}

/// A client for key documents. Redirects are followed, at most
/// [`MAX_REDIRECTS`], only to an `https` URL without userinfo: SPIFFE
/// Federation §5.2.1.4 asks bundle endpoint clients to follow a redirect to
/// a valid bundle endpoint URL.
fn client(timeout: Duration, tls: &PdpTls) -> Result<reqwest::Client, String> {
    // reqwest is built without a bundled crypto provider; as for the PDP
    // client, install aws-lc-rs unless the process already chose one.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let redirects = reqwest::redirect::Policy::custom(|attempt| {
        let url = attempt.url();
        if attempt.previous().len() > MAX_REDIRECTS
            || url.scheme() != "https"
            || !url.username().is_empty()
            || url.password().is_some()
        {
            attempt.stop()
        } else {
            attempt.follow()
        }
    });
    let mut builder = reqwest::Client::builder()
        .timeout(timeout)
        .redirect(redirects);
    if let Some(ca) = &tls.ca_pem {
        let roots = reqwest::Certificate::from_pem_bundle(ca)
            .map_err(|e| format!("key_fetch.ca_file: {e}"))?;
        if roots.is_empty() {
            return Err("key_fetch.ca_file holds no certificate".into());
        }
        builder = builder.tls_certs_only(roots);
    }
    if let Some(identity) = &tls.identity_pem {
        builder = builder.identity(
            reqwest::Identity::from_pem(identity)
                .map_err(|e| format!("key_fetch client certificate: {e}"))?,
        );
    }
    builder
        .build()
        .map_err(|e| format!("key fetch client: {e}"))
}

/// The error and its causes, without the URL: reqwest's own message for a
/// failed connection does not say whether TLS or the network failed.
fn describe(error: reqwest::Error) -> String {
    let error = error.without_url();
    let mut out = error.to_string();
    let mut source = std::error::Error::source(&error);
    while let Some(cause) = source {
        out.push_str(": ");
        out.push_str(&cause.to_string());
        source = cause.source();
    }
    out
}

/// GETs a key document: a 2xx response of at most 1 MiB.
async fn fetch(client: &reqwest::Client, url: &str) -> Result<Vec<u8>, String> {
    let mut response = client
        .get(url)
        .header(
            reqwest::header::ACCEPT,
            "application/json, application/jwk-set+json",
        )
        .send()
        .await
        .map_err(describe)?;
    if !response.status().is_success() {
        return Err(format!("status {}", response.status().as_u16()));
    }
    if response
        .content_length()
        .is_some_and(|len| len > MAX_DOCUMENT as u64)
    {
        return Err("response larger than 1 MiB".into());
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(describe)? {
        body.extend_from_slice(&chunk);
        if body.len() > MAX_DOCUMENT {
            return Err("response larger than 1 MiB".into());
        }
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU8, Ordering};
    use std::time::Duration;

    use axum::Router;
    use axum::http::{StatusCode, header};
    use axum::routing::get;
    use serde_json::{Value, json};
    use visado_credentials::{Authenticator, JwtBundle, OAuthIssuer, RequestView, WitIssuer};
    use visado_testkit::{
        NOW, OAUTH_ISSUER, TRUST_DOMAIN, access_token, jwt_bundle, jwt_svid, oauth_jwks,
    };

    use super::{
        Keys, MAX_DOCUMENT, MAX_REFRESH_HINT, MIN_REFRESH_HINT, Origin, Source, TrustRefresh,
    };

    const AGENT: &str = "spiffe://td.example/agent-a";
    const AUDIENCE: &str = "spiffe://td.example/visado";

    fn empty() -> jsonwebtoken::jwk::JwkSet {
        jsonwebtoken::jwk::JwkSet { keys: Vec::new() }
    }

    /// Whether `auth` takes `Authorization: Bearer token`.
    fn accepts(auth: &Authenticator, token: &str) -> bool {
        let headers = vec![("authorization".to_owned(), format!("Bearer {token}"))];
        let view = RequestView {
            method: "GET",
            scheme: "https",
            authority: "tools.td.example",
            path: "/",
            headers: &headers,
            body: None,
            peer_certificate: None,
        };
        auth.authenticate(&view, NOW).is_ok()
    }

    fn refresh(sources: Vec<Source>) -> TrustRefresh {
        TrustRefresh {
            sources,
            refresh: Duration::from_secs(300),
            timeout: Duration::from_secs(2),
            tls: None,
        }
    }

    async fn serve(router: Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        format!("http://{addr}")
    }

    /// A document that does not read, whole, changes nothing.
    #[test]
    fn a_bad_document_keeps_the_keys_held() {
        let bundle = JwtBundle::new(TRUST_DOMAIN, empty());
        let oauth = OAuthIssuer::new(OAUTH_ISSUER, AUDIENCE, empty());
        let auth = Authenticator::new()
            .with_jwt_bundle(bundle.clone())
            .with_jwt_svid_audience(AUDIENCE)
            .with_oauth_issuer(oauth.clone());
        let svid = jwt_svid(AGENT, AUDIENCE, NOW + 300);
        let at = access_token("alice", "client-1", "s", AUDIENCE, NOW + 300);

        let spiffe = Keys::Spiffe(bundle);
        let mut held = jwt_bundle();
        held["spiffe_refresh_hint"] = json!(60);
        assert_eq!(spiffe.apply(held.to_string().as_bytes()), Ok(Some(60)));
        assert!(accepts(&auth, &svid));
        for bad in [
            &b"not json"[..],
            br#"{"keys": []}"#,
            br#"{"keys": [{"kty": "EC", "use": "jwt-svid", "crv": "P-256"}]}"#,
        ] {
            assert!(spiffe.apply(bad).is_err());
            assert!(accepts(&auth, &svid), "{}", String::from_utf8_lossy(bad));
        }

        // The anchor map names the OAuth key itself, so a set holding it is
        // refused as a whole.
        let thumbprint =
            serde_json::from_value::<jsonwebtoken::jwk::Jwk>(oauth_jwks()["keys"][0].clone())
                .unwrap()
                .thumbprint(jsonwebtoken::jwk::ThumbprintHash::SHA256)
                .unwrap();
        let oauth_keys = |anchors: BTreeMap<String, String>| Keys::OAuth {
            issuer: oauth.clone(),
            anchors: Arc::new(anchors),
        };
        let open = oauth_keys(BTreeMap::new());
        assert_eq!(open.apply(oauth_jwks().to_string().as_bytes()), Ok(None));
        assert!(accepts(&auth, &at));
        let anchored = oauth_keys(BTreeMap::from([(thumbprint, "[aat] x".to_owned())]));
        let err = anchored
            .apply(oauth_jwks().to_string().as_bytes())
            .unwrap_err();
        assert!(err.contains("[aat] x trust anchor key"), "{err}");
        let mut odd = oauth_jwks();
        odd["keys"]
            .as_array_mut()
            .unwrap()
            .push(json!({ "kty": "OKP", "crv": "P-256", "x": "AAAA", "kid": "k2" }));
        for (case, bad) in [
            ("empty", json!({ "keys": [] })),
            ("no thumbprint", odd),
            ("not a set", json!({ "keys": "none" })),
        ] {
            assert!(open.apply(bad.to_string().as_bytes()).is_err(), "{case}");
            assert!(accepts(&auth, &at), "{case}");
        }

        let wit = WitIssuer::new(TRUST_DOMAIN);
        let wit_keys = Keys::Wit {
            issuer: wit,
            fixed: Vec::new(),
        };
        assert!(wit_keys.apply(br#"{"keys": []}"#).is_err());
    }

    /// A bundle endpoint is fetched and its keys used; a failed fetch keeps
    /// them, and the refresh hint sets the next fetch.
    #[tokio::test]
    async fn a_bundle_endpoint_is_fetched_and_a_failed_fetch_keeps_the_keys() {
        // 0: the bundle with a hint, 1: 503, 2: a bundle with no jwt-svid
        // key, 3: a body over the limit.
        let mode = Arc::new(AtomicU8::new(0));
        let serving = Arc::clone(&mode);
        let base = serve(Router::new().route(
            "/bundle",
            get(move || {
                let mode = serving.load(Ordering::SeqCst);
                async move {
                    let mut bundle = jwt_bundle();
                    bundle["spiffe_refresh_hint"] = json!(5);
                    match mode {
                        0 => (StatusCode::OK, bundle.to_string()),
                        1 => (StatusCode::SERVICE_UNAVAILABLE, String::new()),
                        2 => (StatusCode::OK, json!({ "keys": [] }).to_string()),
                        _ => (StatusCode::OK, " ".repeat(MAX_DOCUMENT + 1)),
                    }
                }
            }),
        ))
        .await;
        let bundle = JwtBundle::new(TRUST_DOMAIN, empty());
        let auth = Authenticator::new()
            .with_jwt_bundle(bundle.clone())
            .with_jwt_svid_audience(AUDIENCE);
        let svid = jwt_svid(AGENT, AUDIENCE, NOW + 300);
        let origin = Origin::Url(format!("{base}/bundle"));
        let trust = refresh(vec![Source {
            keys: Keys::Spiffe(bundle),
            origin: origin.clone(),
        }]);
        let source = &trust.sources[0];
        assert!(!accepts(&auth, &svid), "nothing fetched yet");

        let mut last = None;
        let hint = trust.refresh_one(source, &mut last).await.unwrap();
        assert_eq!(hint, Some(5));
        assert!(accepts(&auth, &svid));
        assert_eq!(
            trust.next(&origin, hint),
            Duration::from_secs(MIN_REFRESH_HINT),
            "a hint below the floor"
        );
        assert_eq!(
            trust.next(&origin, Some(u64::MAX)),
            Duration::from_secs(MAX_REFRESH_HINT)
        );
        assert_eq!(trust.next(&origin, Some(600)), Duration::from_secs(600));
        assert_eq!(trust.next(&origin, None), Duration::from_secs(300));

        for (failure, expected) in [(1, "status 503"), (2, "no key"), (3, "1 MiB")] {
            mode.store(failure, Ordering::SeqCst);
            let err = trust.refresh_one(source, &mut last).await.unwrap_err();
            assert!(err.contains(expected), "{err}");
            assert!(accepts(&auth, &svid), "{expected}");
        }
    }

    /// A `jwks_uri` that cannot be reached, or that redirects to plain
    /// http, keeps the issuer's keys.
    #[tokio::test]
    async fn a_jwks_uri_fetch_error_keeps_the_keys() {
        let base = serve(
            Router::new()
                .route(
                    "/jwks",
                    get(|| async {
                        (
                            [(header::CONTENT_TYPE, "application/jwk-set+json")],
                            oauth_jwks().to_string(),
                        )
                    }),
                )
                .route(
                    "/moved",
                    get(|| async { (StatusCode::FOUND, [(header::LOCATION, "/jwks")]) }),
                ),
        )
        .await;
        let oauth = OAuthIssuer::new(OAUTH_ISSUER, AUDIENCE, empty());
        let auth = Authenticator::new().with_oauth_issuer(oauth.clone());
        let at = access_token("alice", "client-1", "s", AUDIENCE, NOW + 300);
        let source = |url: String| Source {
            keys: Keys::OAuth {
                issuer: oauth.clone(),
                anchors: Arc::default(),
            },
            origin: Origin::Url(url),
        };
        let trust = refresh(vec![
            source(format!("{base}/jwks")),
            source("http://127.0.0.1:9/jwks".into()),
            source(format!("{base}/moved")),
        ]);
        let mut last = None;
        assert_eq!(
            trust.refresh_one(&trust.sources[0], &mut last).await,
            Ok(None)
        );
        assert!(accepts(&auth, &at));
        assert!(
            trust
                .refresh_one(&trust.sources[1], &mut None)
                .await
                .is_err()
        );
        let moved = trust.refresh_one(&trust.sources[2], &mut None).await;
        assert_eq!(
            moved,
            Err("status 302".into()),
            "an http redirect is not followed"
        );
        assert!(accepts(&auth, &at));
    }

    /// A key file is read at startup, where a bad one stops it, and again on
    /// each reload, where a bad one keeps the keys held.
    #[tokio::test]
    async fn a_key_file_is_reread_and_a_bad_one_keeps_the_keys() {
        let dir = std::env::temp_dir().join(format!("visado-trust-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("bundle.json");
        let bundle = JwtBundle::new(TRUST_DOMAIN, empty());
        let auth = Authenticator::new()
            .with_jwt_bundle(bundle.clone())
            .with_jwt_svid_audience(AUDIENCE);
        let svid = jwt_svid(AGENT, AUDIENCE, NOW + 300);
        let trust = refresh(vec![Source {
            keys: Keys::Spiffe(bundle),
            origin: Origin::File(path.clone()),
        }]);

        std::fs::write(&path, "{").unwrap();
        let startup = trust.load_files();
        std::fs::write(&path, jwt_bundle().to_string()).unwrap();
        let loaded = trust.load_files();
        let held = accepts(&auth, &svid);
        let mut last = None;

        std::fs::write(&path, json!({ "keys": [] }).to_string()).unwrap();
        let bad = trust.refresh_one(&trust.sources[0], &mut last).await;
        let kept = accepts(&auth, &svid);
        // The keys go when a good file without them replaces the bundle.
        let mut other: Value = jwt_bundle();
        other["keys"].as_array_mut().unwrap().remove(0);
        std::fs::write(&path, other.to_string()).unwrap();
        let good = trust.refresh_one(&trust.sources[0], &mut last).await;
        let rotated = accepts(&auth, &svid);
        std::fs::remove_dir_all(&dir).unwrap();

        assert!(
            startup
                .unwrap_err()
                .starts_with("jwt_svid.trust_bundles td.example: ")
        );
        assert_eq!(loaded, Ok(()));
        assert!(held);
        assert!(bad.is_err());
        assert!(kept, "a bad file took the keys away");
        assert_eq!(good, Ok(None));
        assert!(!rotated, "the svid-es key was dropped from the file");
        assert_eq!(
            trust.next(&trust.sources[0].origin, None),
            super::FILE_RELOAD
        );
    }
}
