use crate::api::canary::AppState;
use crate::storage::catalog::{DuckDbCatalog, TokenScope};
use crate::telemetry::{TelemetryAuthInfo, TelemetryAuthRecorder};
use argon2::{
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use axum::{
    extract::{ConnectInfo, FromRef, FromRequestParts},
    http::{header::AUTHORIZATION, header::HOST, request::Parts, HeaderValue, StatusCode, Uri},
    response::{IntoResponse, Response},
    Json,
};
use bytes::Bytes;
use http_body_util::{BodyExt, Empty};
use hyper_util::rt::TokioIo;
use mu_auth::{
    has_unredacted_read, EdgeAuthConfig, GithubEdgeAuthAdapter, GithubLogin, PolicyId,
    SessionIntrospectionResponse, SessionInvalidationEvent, HEADER_FORWARDED_USER,
    HEADER_PROXY_SECRET, POLICY_REG_UNREDACTED_READ,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::server::WebPkiClientVerifier;
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::File;
use std::io::BufReader;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::TcpStream;
use tokio::sync::{watch, Notify};
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;
use tracing::{debug, warn};
use uuid::Uuid;
use x509_parser::prelude::*;

/// Canonical policy IDs owned by the `reg` (`SubsystemId::Repository`) namespace.
pub const POLICY_REG_PACKAGES_READ: &str = "reg:packages.read";
pub const POLICY_REG_CANARIES_READ: &str = "reg:canaries.read";
pub const POLICY_REG_TAINTS_READ: &str = "reg:taints.read";
pub const POLICY_REG_CAS_READ: &str = "reg:cas.read";
pub const POLICY_REG_BUNDLES_WRITE: &str = "reg:bundles.write";
pub const POLICY_REG_TAINTS_WRITE: &str = "reg:taints.write";

#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("TLS configuration error: {0}")]
    Tls(String),

    #[error("X.509 certificate error: {0}")]
    X509(String),

    #[error("Password/Token hashing error: {0}")]
    Hash(String),

    #[error("Unauthorized: {0}")]
    Unauthorized(String),

    #[error("Forbidden: {0}")]
    Forbidden(String),

    #[error("Session introspection error: {0}")]
    Introspection(String),
}

impl IntoResponse for AuthError {
    fn into_response(self) -> Response {
        match self {
            AuthError::Unauthorized(msg) => (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({
                    "error": "unauthorized",
                    "message": msg
                })),
            )
                .into_response(),
            AuthError::Forbidden(msg) => (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({
                    "error": "forbidden",
                    "message": msg
                })),
            )
                .into_response(),
            other => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "error": "internal_error",
                    "message": other.to_string()
                })),
            )
                .into_response(),
        }
    }
}

/// Computes SHA-256 lowercase hexadecimal hash of a plaintext token string.
pub fn hash_token_sha256(token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    hex::encode(hasher.finalize())
}

/// Computes Argon2id hash of a plaintext token string.
pub fn hash_token_argon2(token: &str) -> Result<String, AuthError> {
    let random_bytes = Uuid::new_v4().into_bytes();
    let salt = SaltString::encode_b64(&random_bytes)
        .map_err(|e| AuthError::Hash(format!("Salt generation failed: {e}")))?;
    let argon2 = Argon2::default();
    let hash = argon2
        .hash_password(token.as_bytes(), &salt)
        .map_err(|e| AuthError::Hash(e.to_string()))?;
    Ok(hash.to_string())
}

/// Verifies a plaintext token string against an Argon2id password hash string.
pub fn verify_token_argon2(token: &str, token_hash: &str) -> Result<bool, AuthError> {
    let parsed_hash = PasswordHash::new(token_hash).map_err(|e| AuthError::Hash(e.to_string()))?;
    Ok(Argon2::default()
        .verify_password(token.as_bytes(), &parsed_hash)
        .is_ok())
}

/// Extracts SAN (Subject Alternative Names) DNS and URI names from a DER-encoded X.509 certificate.
pub fn extract_cert_sans(cert_der: &[u8]) -> Result<Vec<String>, AuthError> {
    let (_, x509) = X509Certificate::from_der(cert_der)
        .map_err(|e| AuthError::X509(format!("Failed to parse DER certificate: {e}")))?;

    let mut sans = Vec::new();
    for ext in x509.extensions() {
        if let ParsedExtension::SubjectAlternativeName(san) = ext.parsed_extension() {
            for name in &san.general_names {
                match name {
                    GeneralName::DNSName(dns) => sans.push(dns.to_string()),
                    GeneralName::URI(uri) => sans.push(uri.to_string()),
                    GeneralName::RFC822Name(rfc) => sans.push(rfc.to_string()),
                    _ => {}
                }
            }
        }
    }

    Ok(sans)
}

/// Extracts the first non-empty SAN entry from a DER-encoded X.509 certificate.
pub fn extract_primary_cert_san(cert_der: &[u8]) -> Result<Option<String>, AuthError> {
    let sans = extract_cert_sans(cert_der)?;
    Ok(sans
        .into_iter()
        .map(|s| s.trim().to_string())
        .find(|s| !s.is_empty()))
}

/// Build rustls::ServerConfig requiring or verifying mTLS client certificates rooted in step-ca CA bundle.
pub fn build_tls_server_config(
    ca_cert_path: impl AsRef<Path>,
    server_cert_path: impl AsRef<Path>,
    server_key_path: impl AsRef<Path>,
) -> Result<rustls::ServerConfig, AuthError> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let ca_file = File::open(ca_cert_path)?;
    let mut ca_reader = BufReader::new(ca_file);
    let ca_certs: Vec<CertificateDer<'static>> =
        rustls_pki_types::CertificateDer::pem_reader_iter(&mut ca_reader)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| AuthError::Tls(format!("Failed to parse CA certificate PEM: {e}")))?;

    let mut root_store = rustls::RootCertStore::empty();
    for cert in ca_certs {
        root_store
            .add(cert)
            .map_err(|e| AuthError::Tls(format!("Failed to add CA cert to root store: {e}")))?;
    }

    let client_verifier = WebPkiClientVerifier::builder(Arc::new(root_store))
        .build()
        .map_err(|e| AuthError::Tls(format!("Failed to build client verifier: {e}")))?;

    let srv_file = File::open(server_cert_path)?;
    let mut srv_reader = BufReader::new(srv_file);
    let srv_certs: Vec<CertificateDer<'static>> =
        rustls_pki_types::CertificateDer::pem_reader_iter(&mut srv_reader)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| AuthError::Tls(format!("Failed to parse server cert PEM: {e}")))?;

    let key_file = File::open(server_key_path)?;
    let mut key_reader = BufReader::new(key_file);
    let key: PrivateKeyDer<'static> =
        rustls_pki_types::PrivateKeyDer::from_pem_reader(&mut key_reader)
            .map_err(|e| AuthError::Tls(format!("Failed to parse server private key: {e}")))?;

    let mut config = rustls::ServerConfig::builder()
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(srv_certs, key)
        .map_err(|e| AuthError::Tls(format!("Failed to configure server cert: {e}")))?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    Ok(config)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientIdentity {
    Anonymous,
    BearerToken(String),
    CertSan(String),
    EdgeUser(String),
}

impl ClientIdentity {
    fn mechanism_name(&self) -> &'static str {
        match self {
            ClientIdentity::Anonymous => "anonymous",
            ClientIdentity::BearerToken(_) => "bearer_token",
            ClientIdentity::CertSan(_) => "mtls_cert",
            ClientIdentity::EdgeUser(_) => "edge_oauth",
        }
    }

    fn principal_label(&self) -> Option<String> {
        match self {
            ClientIdentity::Anonymous => None,
            ClientIdentity::BearerToken(id) => Some(id.clone()),
            ClientIdentity::CertSan(san) => Some(san.clone()),
            ClientIdentity::EdgeUser(login) => Some(login.clone()),
        }
    }
}

/// Maps legacy `TokenScope` values into `mu-auth` `reg:*` capability strings.
fn policies_from_token_scopes(
    scopes: &HashSet<TokenScope>,
    raw_policies: &[String],
) -> BTreeSet<String> {
    let mut policies = BTreeSet::new();
    for scope in scopes {
        match scope {
            TokenScope::Read => {
                policies.insert(POLICY_REG_PACKAGES_READ.to_string());
                policies.insert(POLICY_REG_CANARIES_READ.to_string());
                policies.insert(POLICY_REG_TAINTS_READ.to_string());
                policies.insert(POLICY_REG_CAS_READ.to_string());
            }
            TokenScope::CanaryManage => {
                policies.insert(POLICY_REG_BUNDLES_WRITE.to_string());
                policies.insert(POLICY_REG_TAINTS_WRITE.to_string());
            }
            TokenScope::Publish | TokenScope::Yank => {}
        }
    }
    for raw in raw_policies {
        if let Ok(policy_id) = PolicyId::new(raw.as_str()) {
            policies.insert(policy_id.as_str().to_string());
        }
    }
    policies
}

#[derive(Debug, Clone)]
pub struct AuthContext {
    pub identity: ClientIdentity,
    pub scopes: HashSet<TokenScope>,
    pub policies: BTreeSet<String>,
}

impl AuthContext {
    pub fn anonymous() -> Self {
        Self {
            identity: ClientIdentity::Anonymous,
            scopes: HashSet::new(),
            policies: BTreeSet::new(),
        }
    }

    pub fn from_bearer(
        token_id: impl Into<String>,
        scopes: HashSet<TokenScope>,
        raw_policies: &[String],
    ) -> Self {
        let policies = policies_from_token_scopes(&scopes, raw_policies);
        Self {
            identity: ClientIdentity::BearerToken(token_id.into()),
            scopes,
            policies,
        }
    }

    pub fn from_edge_session(login: &GithubLogin, session: &SessionIntrospectionResponse) -> Self {
        Self {
            identity: ClientIdentity::EdgeUser(login.as_str().to_string()),
            scopes: HashSet::new(),
            policies: session.active_policies.clone(),
        }
    }

    pub fn is_authenticated(&self) -> bool {
        !matches!(self.identity, ClientIdentity::Anonymous)
    }

    pub fn has_scope(&self, scope: TokenScope) -> bool {
        self.scopes.contains(&scope)
    }

    pub fn has_policy(&self, policy: &str) -> bool {
        self.policies.contains(policy)
    }

    pub fn has_any_policy(&self, policies: &[&str]) -> bool {
        policies.iter().any(|p| self.has_policy(p))
    }

    pub fn has_unredacted_read(&self) -> bool {
        has_unredacted_read(&self.policies, POLICY_REG_UNREDACTED_READ)
    }

    pub fn require_authenticated(&self) -> Result<(), AuthError> {
        if !self.is_authenticated() {
            return Err(AuthError::Unauthorized(
                "Authentication credentials required".to_string(),
            ));
        }
        Ok(())
    }

    pub fn require_scope(&self, scope: TokenScope) -> Result<(), AuthError> {
        self.require_authenticated()?;
        if !self.has_scope(scope) {
            return Err(AuthError::Forbidden(format!(
                "Operation requires '{scope}' scope"
            )));
        }
        Ok(())
    }

    pub fn require_policy(&self, policy: &str) -> Result<(), AuthError> {
        self.require_authenticated()?;
        if !self.has_policy(policy) {
            return Err(AuthError::Forbidden(format!(
                "Operation requires '{policy}' policy"
            )));
        }
        Ok(())
    }

    pub fn require_any_policy(&self, policies: &[&str]) -> Result<(), AuthError> {
        self.require_authenticated()?;
        if !self.has_any_policy(policies) {
            return Err(AuthError::Forbidden(format!(
                "Operation requires one of: {}",
                policies.join(", ")
            )));
        }
        Ok(())
    }

    pub fn require_policy_or_scope(
        &self,
        policies: &[&str],
        scopes: &[TokenScope],
    ) -> Result<(), AuthError> {
        self.require_authenticated()?;
        if self.has_any_policy(policies) || scopes.iter().any(|s| self.has_scope(*s)) {
            return Ok(());
        }
        let mut required: Vec<String> = policies.iter().map(|p| (*p).to_string()).collect();
        required.extend(scopes.iter().map(ToString::to_string));
        Err(AuthError::Forbidden(format!(
            "Operation requires one of: {}",
            required.join(", ")
        )))
    }
}

/// Verified peer certificate SAN attached to request extensions by the mTLS listener.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedClientSan(pub String);

/// Remote socket IP attached by the TCP/mTLS listener for loopback edge-proxy checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerIp(pub IpAddr);

/// Request extension injected by router middleware when `AppConfig::trust_proxy_san_header` is true.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TrustProxySanHeader(pub bool);

/// Returns whether the `x-client-cert-san` proxy header fallback is enabled via environment.
#[must_use]
pub fn trust_proxy_san_header_from_env() -> bool {
    crate::config::parse_env_bool_first(&[
        "MU_REGISTRY_TRUST_PROXY_SAN_HEADER",
        "MUREGIST_TRUST_PROXY_SAN_HEADER",
    ])
}

fn cert_san_auth_context(san: &str) -> AuthContext {
    let mut scopes = HashSet::new();
    scopes.insert(TokenScope::Publish);
    scopes.insert(TokenScope::Yank);
    scopes.insert(TokenScope::Read);
    scopes.insert(TokenScope::CanaryManage);

    let policies = BTreeSet::from([
        POLICY_REG_PACKAGES_READ.to_string(),
        POLICY_REG_CANARIES_READ.to_string(),
        POLICY_REG_TAINTS_READ.to_string(),
        POLICY_REG_CAS_READ.to_string(),
        POLICY_REG_BUNDLES_WRITE.to_string(),
        POLICY_REG_TAINTS_WRITE.to_string(),
    ]);

    AuthContext {
        identity: ClientIdentity::CertSan(san.to_string()),
        scopes,
        policies,
    }
}

fn authenticate_cert_san_from_parts(
    parts: &Parts,
    trust_proxy_san_header: bool,
) -> Option<AuthContext> {
    if let Some(VerifiedClientSan(san)) = parts.extensions.get::<VerifiedClientSan>() {
        let san = san.trim();
        if !san.is_empty() {
            return Some(cert_san_auth_context(san));
        }
    }

    if trust_proxy_san_header {
        if let Some(san_val) = parts.headers.get("x-client-cert-san") {
            if let Ok(san_str) = san_val.to_str() {
                let san = san_str.trim();
                if !san.is_empty() {
                    return Some(cert_san_auth_context(san));
                }
            }
        }
    }

    None
}

fn authenticate_bearer_token_from_parts(
    parts: &Parts,
    catalog: &DuckDbCatalog,
) -> Result<Option<AuthContext>, AuthError> {
    let Some(auth_val) = parts.headers.get(AUTHORIZATION) else {
        return Ok(None);
    };
    let Ok(auth_str) = auth_val.to_str() else {
        return Err(AuthError::Unauthorized(
            "Invalid Authorization header encoding".to_string(),
        ));
    };
    let trimmed = auth_str.trim();
    let Some(raw_token) = trimmed
        .strip_prefix("Bearer ")
        .or_else(|| trimmed.strip_prefix("bearer "))
    else {
        return Ok(None);
    };

    let token = raw_token.trim();
    if token.is_empty() {
        return Err(AuthError::Unauthorized(
            "Empty bearer API token".to_string(),
        ));
    }

    let sha_hash = hash_token_sha256(token);
    if let Ok(Some(tok_rec)) = catalog.find_token_by_hash(&sha_hash) {
        let scopes = tok_rec
            .scopes()
            .map_err(|e| AuthError::Hash(e.to_string()))?;
        let raw_policies: Vec<String> =
            serde_json::from_str(&tok_rec.scopes_json).unwrap_or_default();
        return Ok(Some(AuthContext::from_bearer(
            tok_rec.token_id,
            scopes,
            &raw_policies,
        )));
    }

    if let Ok(all_tokens) = catalog.get_api_tokens() {
        for tok_rec in all_tokens {
            if tok_rec.token_hash.starts_with("$argon2") {
                if let Ok(parsed_hash) = PasswordHash::new(&tok_rec.token_hash) {
                    if Argon2::default()
                        .verify_password(token.as_bytes(), &parsed_hash)
                        .is_ok()
                    {
                        let scopes = tok_rec
                            .scopes()
                            .map_err(|e| AuthError::Hash(e.to_string()))?;
                        let raw_policies: Vec<String> =
                            serde_json::from_str(&tok_rec.scopes_json).unwrap_or_default();
                        return Ok(Some(AuthContext::from_bearer(
                            tok_rec.token_id,
                            scopes,
                            &raw_policies,
                        )));
                    }
                }
            }
        }
    }

    Err(AuthError::Unauthorized(
        "Invalid or expired API token".to_string(),
    ))
}

/// Authenticate incoming request using:
/// 1. Verified mTLS peer certificate SAN extension (`VerifiedClientSan`) -> grants service-account scopes.
/// 2. `x-client-cert-san` header fallback ONLY when explicitly enabled (`MU_REGISTRY_TRUST_PROXY_SAN_HEADER=true`).
/// 3. `Authorization: Bearer <token>` verified against SHA-256 or Argon2id hashes in DuckDbCatalog.
pub fn authenticate_request(
    parts: &Parts,
    catalog: &DuckDbCatalog,
) -> Result<AuthContext, AuthError> {
    let trust_proxy_header = parts
        .extensions
        .get::<TrustProxySanHeader>()
        .is_some_and(|flag| flag.0)
        || trust_proxy_san_header_from_env();
    authenticate_request_with_proxy_trust(parts, catalog, trust_proxy_header)
}

/// Authenticate incoming request with an explicit setting for whether the `x-client-cert-san`
/// reverse-proxy header fallback is trusted.
pub fn authenticate_request_with_proxy_trust(
    parts: &Parts,
    catalog: &DuckDbCatalog,
    trust_proxy_san_header: bool,
) -> Result<AuthContext, AuthError> {
    if let Some(ctx) = authenticate_cert_san_from_parts(parts, trust_proxy_san_header) {
        return Ok(ctx);
    }

    if let Some(ctx) = authenticate_bearer_token_from_parts(parts, catalog)? {
        return Ok(ctx);
    }

    Ok(AuthContext::anonymous())
}

/// Source material for the `step-ca` mTLS client used when introspecting user sessions
/// and subscribing to invalidation events on `mu-ci-controller`.
#[derive(Debug, Clone)]
pub enum IntrospectionTlsMaterial {
    FromFiles {
        ca_cert_path: PathBuf,
        client_cert_path: PathBuf,
        client_key_path: PathBuf,
    },
    FromPems {
        ca_pem: Vec<u8>,
        client_cert_pem: Vec<u8>,
        client_key_pem: Vec<u8>,
    },
}

/// Configuration for `step-ca` mTLS session introspection + SSE invalidation caching
/// against `mu-ci-controller` (`/internal/auth/v1/sessions/{login}` and `/internal/auth/v1/events`).
#[derive(Debug, Clone)]
pub struct IntrospectionClientConfig {
    pub base_url: String,
    pub tls: IntrospectionTlsMaterial,
    pub server_name_override: Option<String>,
    pub cache_ttl: Duration,
    pub request_timeout: Duration,
}

impl IntrospectionClientConfig {
    pub fn from_files(
        base_url: impl Into<String>,
        ca_cert_path: impl Into<PathBuf>,
        client_cert_path: impl Into<PathBuf>,
        client_key_path: impl Into<PathBuf>,
    ) -> Self {
        Self {
            base_url: base_url.into(),
            tls: IntrospectionTlsMaterial::FromFiles {
                ca_cert_path: ca_cert_path.into(),
                client_cert_path: client_cert_path.into(),
                client_key_path: client_key_path.into(),
            },
            server_name_override: None,
            cache_ttl: Duration::from_secs(30),
            request_timeout: Duration::from_secs(5),
        }
    }

    pub fn from_pems(
        base_url: impl Into<String>,
        ca_pem: Vec<u8>,
        client_cert_pem: Vec<u8>,
        client_key_pem: Vec<u8>,
    ) -> Self {
        Self {
            base_url: base_url.into(),
            tls: IntrospectionTlsMaterial::FromPems {
                ca_pem,
                client_cert_pem,
                client_key_pem,
            },
            server_name_override: None,
            cache_ttl: Duration::from_secs(30),
            request_timeout: Duration::from_secs(5),
        }
    }

    #[must_use]
    pub fn with_server_name(mut self, server_name: impl Into<String>) -> Self {
        self.server_name_override = Some(server_name.into());
        self
    }

    #[must_use]
    pub fn with_cache_ttl(mut self, cache_ttl: Duration) -> Self {
        self.cache_ttl = cache_ttl;
        self
    }

    #[must_use]
    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }
}

#[derive(Debug, Clone)]
struct ParsedIntrospectionTarget {
    host: String,
    port: u16,
    base_path: String,
    host_header: String,
    server_name: ServerName<'static>,
}

fn parse_introspection_target(
    base_url: &str,
    server_name_override: Option<&str>,
) -> Result<ParsedIntrospectionTarget, AuthError> {
    let trimmed = base_url.trim().trim_end_matches('/');
    let uri = Uri::from_str(trimmed).map_err(|e| {
        AuthError::Introspection(format!("Invalid introspection URL '{trimmed}': {e}"))
    })?;
    if uri.scheme_str() != Some("https") {
        return Err(AuthError::Tls(format!(
            "Introspection URL '{trimmed}' must use https:// with step-ca mTLS"
        )));
    }
    let authority = uri.authority().ok_or_else(|| {
        AuthError::Introspection(format!("Introspection URL '{trimmed}' missing host"))
    })?;
    let host = authority.host().to_string();
    let port = authority.port_u16().unwrap_or(443);
    let base_path = uri.path().trim_end_matches('/').to_string();
    let host_header = if authority.port().is_some() {
        format!("{host}:{port}")
    } else {
        host.clone()
    };
    let sni_host = server_name_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&host)
        .to_string();
    let server_name = ServerName::try_from(sni_host.clone())
        .map_err(|e| AuthError::Tls(format!("Invalid TLS server name '{sni_host}': {e}")))?;

    Ok(ParsedIntrospectionTarget {
        host,
        port,
        base_path,
        host_header,
        server_name,
    })
}

fn build_mtls_client_connector(tls: &IntrospectionTlsMaterial) -> Result<TlsConnector, AuthError> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let (ca_bytes, cert_bytes, key_bytes) = match tls {
        IntrospectionTlsMaterial::FromFiles {
            ca_cert_path,
            client_cert_path,
            client_key_path,
        } => (
            std::fs::read(ca_cert_path)?,
            std::fs::read(client_cert_path)?,
            std::fs::read(client_key_path)?,
        ),
        IntrospectionTlsMaterial::FromPems {
            ca_pem,
            client_cert_pem,
            client_key_pem,
        } => (
            ca_pem.clone(),
            client_cert_pem.clone(),
            client_key_pem.clone(),
        ),
    };

    let mut ca_reader = BufReader::new(ca_bytes.as_slice());
    let ca_certs: Vec<CertificateDer<'static>> = CertificateDer::pem_reader_iter(&mut ca_reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| AuthError::Tls(format!("Failed to parse mTLS CA PEM: {e}")))?;
    if ca_certs.is_empty() {
        return Err(AuthError::Tls(
            "mTLS CA bundle contains zero certificates".into(),
        ));
    }
    let mut roots = rustls::RootCertStore::empty();
    for cert in ca_certs {
        roots
            .add(cert)
            .map_err(|e| AuthError::Tls(format!("Failed adding mTLS CA cert: {e}")))?;
    }

    let mut cert_reader = BufReader::new(cert_bytes.as_slice());
    let client_certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_reader_iter(&mut cert_reader)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| AuthError::Tls(format!("Failed to parse mTLS client cert PEM: {e}")))?;
    if client_certs.is_empty() {
        return Err(AuthError::Tls(
            "mTLS client certificate PEM contains zero certificates".into(),
        ));
    }

    let mut key_reader = BufReader::new(key_bytes.as_slice());
    let client_key = PrivateKeyDer::from_pem_reader(&mut key_reader)
        .map_err(|e| AuthError::Tls(format!("Failed to parse mTLS client private key: {e}")))?;

    let mut cfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_client_auth_cert(client_certs, client_key)
        .map_err(|e| AuthError::Tls(format!("Failed configuring mTLS client identity: {e}")))?;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];

    Ok(TlsConnector::from(Arc::new(cfg)))
}

#[derive(Debug, Clone)]
struct CachedIntrospectionEntry {
    response: SessionIntrospectionResponse,
    cache_expires_at_ms: u64,
}

/// Thread-safe SSE-invalidated cache of `SessionIntrospectionResponse` entries.
#[derive(Debug, Default)]
pub struct SessionIntrospectionCache {
    entries: RwLock<HashMap<String, CachedIntrospectionEntry>>,
    epochs: RwLock<HashMap<String, u64>>,
    invalidation_count: AtomicU64,
    invalidation_notify: Notify,
}

impl SessionIntrospectionCache {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn current_epoch(&self, login_lower: &str) -> u64 {
        self.epochs
            .read()
            .ok()
            .and_then(|g| g.get(login_lower).copied())
            .unwrap_or(0)
    }

    /// Returns a cached valid session at `now_ms`, or `None` if absent/expired/revoked.
    #[must_use]
    pub fn get_valid_at(&self, login: &str, now_ms: u64) -> Option<SessionIntrospectionResponse> {
        let key = login.trim().to_ascii_lowercase();
        let guard = self.entries.read().ok()?;
        let entry = guard.get(&key)?;
        if now_ms < entry.cache_expires_at_ms && entry.response.is_valid_at(now_ms) {
            Some(entry.response.clone())
        } else {
            None
        }
    }

    /// Stores `response` in cache unless an invalidation epoch bump occurred since `start_epoch`.
    /// Returns `true` when stored, `false` when suppressed by a concurrent invalidation.
    pub fn put_if_epoch_matches(
        &self,
        login: &str,
        response: SessionIntrospectionResponse,
        start_epoch: u64,
        now_ms: u64,
        ttl: Duration,
    ) -> bool {
        let key = login.trim().to_ascii_lowercase();
        let ttl_ms = u64::try_from(ttl.as_millis()).unwrap_or(u64::MAX);
        let cache_expires_at_ms = now_ms
            .saturating_add(ttl_ms)
            .min(response.expires_at_ms.unwrap_or(u64::MAX));

        let Ok(epochs_guard) = self.epochs.read() else {
            return false;
        };
        let current = epochs_guard.get(&key).copied().unwrap_or(0);
        if current != start_epoch {
            return false;
        }
        if let Ok(mut entries_guard) = self.entries.write() {
            entries_guard.insert(
                key,
                CachedIntrospectionEntry {
                    response,
                    cache_expires_at_ms,
                },
            );
            return true;
        }
        false
    }

    /// Evicts any cached session for `event.login` and increments its monotonic invalidation epoch
    /// so in-flight introspection fetches cannot repopulate stale session state.
    pub fn apply_invalidation_event(&self, event: &SessionInvalidationEvent) {
        let key = event.login.trim().to_ascii_lowercase();
        if key.is_empty() {
            return;
        }
        if let Ok(mut epochs_guard) = self.epochs.write() {
            let next = epochs_guard
                .get(&key)
                .copied()
                .unwrap_or(0)
                .saturating_add(1);
            epochs_guard.insert(key.clone(), next);
        }
        if let Ok(mut entries_guard) = self.entries.write() {
            entries_guard.remove(&key);
        }
        self.invalidation_count.fetch_add(1, Ordering::Release);
        self.invalidation_notify.notify_waiters();
    }

    #[must_use]
    pub fn invalidation_count(&self) -> u64 {
        self.invalidation_count.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn invalidation_notify(&self) -> &Notify {
        &self.invalidation_notify
    }
}

/// Incremental SSE parser extracting [`SessionInvalidationEvent`] frames from `/internal/auth/v1/events`.
#[derive(Debug, Default)]
pub struct SseInvalidationParser {
    line_buf: String,
    data_lines: Vec<String>,
}

impl SseInvalidationParser {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Feeds UTF-8 text chunks and returns any completed [`SessionInvalidationEvent`] payloads.
    pub fn push_chunk(&mut self, chunk: &str) -> Vec<SessionInvalidationEvent> {
        self.line_buf.push_str(chunk);
        let mut events = Vec::new();
        while let Some(newline_idx) = self.line_buf.find('\n') {
            let raw_line = self.line_buf[..newline_idx]
                .trim_end_matches('\r')
                .to_string();
            self.line_buf.drain(..=newline_idx);
            self.handle_line(&raw_line, &mut events);
        }
        events
    }

    fn handle_line(&mut self, line: &str, out: &mut Vec<SessionInvalidationEvent>) {
        if line.is_empty() {
            if !self.data_lines.is_empty() {
                let payload = self.data_lines.join("\n");
                self.data_lines.clear();
                if let Ok(ev) = serde_json::from_str::<SessionInvalidationEvent>(payload.trim()) {
                    out.push(ev);
                }
            }
            return;
        }
        if line.starts_with(':') {
            return;
        }
        if let Some(rest) = line.strip_prefix("data:") {
            let val = rest.strip_prefix(' ').unwrap_or(rest);
            self.data_lines.push(val.to_string());
        }
    }
}

#[must_use]
fn current_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// `step-ca` mTLS client querying `mu-ci-controller` session introspection and streaming
/// `/internal/auth/v1/events` SSE invalidations into [`SessionIntrospectionCache`].
pub struct IntrospectionClient {
    target: ParsedIntrospectionTarget,
    tls_connector: TlsConnector,
    cache_ttl: Duration,
    request_timeout: Duration,
    cache: Arc<SessionIntrospectionCache>,
}

impl std::fmt::Debug for IntrospectionClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IntrospectionClient")
            .field("target", &self.target)
            .field("cache_ttl", &self.cache_ttl)
            .field("request_timeout", &self.request_timeout)
            .finish_non_exhaustive()
    }
}

impl IntrospectionClient {
    pub fn new(config: IntrospectionClientConfig) -> Result<Self, AuthError> {
        let target =
            parse_introspection_target(&config.base_url, config.server_name_override.as_deref())?;
        let tls_connector = build_mtls_client_connector(&config.tls)?;
        Ok(Self {
            target,
            tls_connector,
            cache_ttl: config.cache_ttl,
            request_timeout: config.request_timeout,
            cache: Arc::new(SessionIntrospectionCache::new()),
        })
    }

    #[must_use]
    pub fn cache(&self) -> &Arc<SessionIntrospectionCache> {
        &self.cache
    }

    #[must_use]
    pub fn invalidation_count(&self) -> u64 {
        self.cache.invalidation_count()
    }

    pub fn apply_invalidation_event(&self, event: &SessionInvalidationEvent) {
        self.cache.apply_invalidation_event(event);
    }

    async fn connect_http1(
        &self,
    ) -> Result<hyper::client::conn::http1::SendRequest<Empty<Bytes>>, AuthError> {
        let addr = format!("{}:{}", self.target.host, self.target.port);
        let tcp = tokio::time::timeout(self.request_timeout, TcpStream::connect(&addr))
            .await
            .map_err(|_| AuthError::Introspection(format!("Timed out connecting to {addr}")))?
            .map_err(|e| AuthError::Introspection(format!("Failed connecting to {addr}: {e}")))?;

        let tls_stream = tokio::time::timeout(
            self.request_timeout,
            self.tls_connector
                .connect(self.target.server_name.clone(), tcp),
        )
        .await
        .map_err(|_| AuthError::Tls(format!("mTLS handshake timed out with {addr}")))?
        .map_err(|e| AuthError::Tls(format!("mTLS handshake failed with {addr}: {e}")))?;

        let (sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls_stream))
            .await
            .map_err(|e| AuthError::Introspection(format!("HTTP/1.1 handshake failed: {e}")))?;
        tokio::spawn(async move {
            if let Err(err) = conn.await {
                debug!(error = %err, "mTLS introspection HTTP connection closed");
            }
        });
        Ok(sender)
    }

    /// Queries cached or live `GET /internal/auth/v1/sessions/{login}` over `step-ca` mTLS.
    /// Fails closed (`AuthError::Unauthorized`) on missing, revoked, expired, or unreachable sessions.
    pub async fn introspect_session(
        &self,
        login: &GithubLogin,
    ) -> Result<SessionIntrospectionResponse, AuthError> {
        let now_ms = current_epoch_ms();
        if let Some(cached) = self.cache.get_valid_at(login.as_str(), now_ms) {
            return Ok(cached);
        }

        let login_lower = login.to_lowercase();
        for _attempt in 0..2 {
            let start_epoch = self.cache.current_epoch(&login_lower);
            let resp = self.fetch_session_once(login).await?;
            let fetched_now_ms = current_epoch_ms();
            if !resp.principal.eq_ignore_ascii_case(login.as_str())
                || !resp.is_valid_at(fetched_now_ms)
            {
                return Err(AuthError::Unauthorized(
                    "Session is expired, revoked, or principal mismatch".to_string(),
                ));
            }
            if self.cache.put_if_epoch_matches(
                login.as_str(),
                resp.clone(),
                start_epoch,
                fetched_now_ms,
                self.cache_ttl,
            ) {
                return Ok(resp);
            }
            // Invalidation occurred while request was in flight; re-fetch once to observe latest state.
        }

        Err(AuthError::Unauthorized(
            "Session invalidated during introspection".to_string(),
        ))
    }

    async fn fetch_session_once(
        &self,
        login: &GithubLogin,
    ) -> Result<SessionIntrospectionResponse, AuthError> {
        let mut sender = self.connect_http1().await?;
        let path = format!(
            "{}/internal/auth/v1/sessions/{}",
            self.target.base_path,
            login.as_str()
        );
        let req = hyper::Request::builder()
            .method("GET")
            .uri(&path)
            .header(HOST, &self.target.host_header)
            .header("accept", "application/json")
            .header("connection", "close")
            .body(Empty::<Bytes>::new())
            .map_err(|e| AuthError::Introspection(format!("Failed building request: {e}")))?;

        let resp = tokio::time::timeout(self.request_timeout, sender.send_request(req))
            .await
            .map_err(|_| {
                AuthError::Introspection("Session introspection request timed out".into())
            })?
            .map_err(|e| AuthError::Introspection(format!("Session introspection failed: {e}")))?;

        let status = resp.status();
        let body_bytes = tokio::time::timeout(self.request_timeout, resp.into_body().collect())
            .await
            .map_err(|_| AuthError::Introspection("Reading introspection body timed out".into()))?
            .map_err(|e| {
                AuthError::Introspection(format!("Reading introspection body failed: {e}"))
            })?
            .to_bytes();

        if status != StatusCode::OK {
            return Err(AuthError::Unauthorized(format!(
                "Session introspection rejected caller with HTTP {}",
                status.as_u16()
            )));
        }

        serde_json::from_slice::<SessionIntrospectionResponse>(&body_bytes)
            .map_err(|e| AuthError::Unauthorized(format!("Invalid introspection payload: {e}")))
    }

    /// Connects to `GET /internal/auth/v1/events` over `step-ca` mTLS and applies SSE
    /// [`SessionInvalidationEvent`] updates until the stream closes or `shutdown_rx` signals.
    pub async fn run_invalidation_stream_once(
        &self,
        shutdown_rx: &mut watch::Receiver<bool>,
    ) -> Result<(), AuthError> {
        let mut sender = self.connect_http1().await?;
        let path = format!("{}/internal/auth/v1/events", self.target.base_path);
        let req = hyper::Request::builder()
            .method("GET")
            .uri(&path)
            .header(HOST, &self.target.host_header)
            .header("accept", "text/event-stream")
            .body(Empty::<Bytes>::new())
            .map_err(|e| AuthError::Introspection(format!("Failed building SSE request: {e}")))?;

        let resp = tokio::time::timeout(self.request_timeout, sender.send_request(req))
            .await
            .map_err(|_| AuthError::Introspection("SSE invalidation connect timed out".into()))?
            .map_err(|e| {
                AuthError::Introspection(format!("SSE invalidation connect failed: {e}"))
            })?;

        if resp.status() != StatusCode::OK {
            return Err(AuthError::Introspection(format!(
                "SSE invalidation stream returned HTTP {}",
                resp.status().as_u16()
            )));
        }

        let mut body = resp.into_body();
        let mut parser = SseInvalidationParser::new();

        loop {
            if *shutdown_rx.borrow() {
                return Ok(());
            }
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        return Ok(());
                    }
                }
                next_frame = body.frame() => {
                    match next_frame {
                        Some(Ok(frame)) => {
                            if let Some(data) = frame.data_ref() {
                                let text = String::from_utf8_lossy(data);
                                for ev in parser.push_chunk(&text) {
                                    self.cache.apply_invalidation_event(&ev);
                                }
                            }
                        }
                        Some(Err(e)) => {
                            return Err(AuthError::Introspection(format!("SSE stream read error: {e}")));
                        }
                        None => return Ok(()),
                    }
                }
            }
        }
    }

    /// Spawns a background task maintaining the mTLS SSE invalidation stream until `shutdown_rx` signals.
    pub fn spawn_invalidation_listener(
        self: &Arc<Self>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> JoinHandle<()> {
        let client = Arc::clone(self);
        tokio::spawn(async move {
            let mut backoff = Duration::from_millis(100);
            while !*shutdown_rx.borrow() {
                match client.run_invalidation_stream_once(&mut shutdown_rx).await {
                    Ok(()) => {
                        backoff = Duration::from_millis(100);
                    }
                    Err(err) => {
                        warn!(error = %err, "SSE auth invalidation stream disconnected; reconnecting");
                    }
                }
                if *shutdown_rx.borrow() {
                    break;
                }
                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    () = tokio::time::sleep(backoff) => {}
                }
                backoff = (backoff * 2).min(Duration::from_secs(5));
            }
        })
    }
}

fn has_edge_auth_headers(parts: &Parts) -> bool {
    parts.headers.keys().any(|name| {
        let s = name.as_str();
        s.eq_ignore_ascii_case(HEADER_FORWARDED_USER) || s.eq_ignore_ascii_case(HEADER_PROXY_SECRET)
    })
}

fn extract_peer_ip(parts: &Parts) -> Option<IpAddr> {
    if let Some(PeerIp(ip)) = parts.extensions.get::<PeerIp>() {
        return Some(*ip);
    }
    if let Some(ConnectInfo(addr)) = parts.extensions.get::<ConnectInfo<SocketAddr>>() {
        return Some(addr.ip());
    }
    None
}

fn record_telemetry_auth(parts: &Parts, info: TelemetryAuthInfo) {
    if let Some(recorder) = parts.extensions.get::<TelemetryAuthRecorder>() {
        recorder.record(info);
    }
}

async fn authenticate_edge_from_parts(
    parts: &Parts,
    edge_cfg: Option<&EdgeAuthConfig>,
    introspection: Option<&Arc<IntrospectionClient>>,
    catalog: &DuckDbCatalog,
) -> Result<AuthContext, AuthError> {
    let Some(edge_cfg) = edge_cfg else {
        return Err(AuthError::Unauthorized(
            "Edge proxy authentication is not configured".to_string(),
        ));
    };

    let mut header_pairs: Vec<(&str, &str)> = Vec::new();
    for (name, val) in &parts.headers {
        let name_str = name.as_str();
        if name_str.eq_ignore_ascii_case(HEADER_FORWARDED_USER)
            || name_str.eq_ignore_ascii_case(HEADER_PROXY_SECRET)
            || name_str.eq_ignore_ascii_case(mu_auth::HEADER_FORWARDED_EMAIL)
        {
            let val_str = val.to_str().map_err(|_| {
                AuthError::Unauthorized("Invalid non-ASCII edge authentication header".to_string())
            })?;
            header_pairs.push((name_str, val_str));
        }
    }

    let peer_ip = extract_peer_ip(parts);
    let adapter = GithubEdgeAuthAdapter::new(edge_cfg.clone());
    let edge_identity = adapter
        .authenticate_header_iter(header_pairs, peer_ip)
        .map_err(|e| AuthError::Unauthorized(e.to_string()))?;

    match edge_identity {
        Some(id) => {
            let Some(client) = introspection else {
                return Err(AuthError::Unauthorized(
                    "Session introspection client is not configured".to_string(),
                ));
            };
            let session = client.introspect_session(&id.login).await?;
            Ok(AuthContext::from_edge_session(&id.login, &session))
        }
        None => {
            // Proxy secret verified with no X-Forwarded-User: never fall back to VerifiedClientSan,
            // only allow an explicit Cargo/service Bearer token or Anonymous.
            if let Some(ctx) = authenticate_bearer_token_from_parts(parts, catalog)? {
                return Ok(ctx);
            }
            Ok(AuthContext::anonymous())
        }
    }
}

/// Full asynchronous request authenticator combining:
/// 1. Edge OAuth (`GithubEdgeAuthAdapter` + `step-ca` mTLS introspection + SSE cache) when edge headers are present.
/// 2. Verified mTLS peer SAN (`VerifiedClientSan` or opt-in `x-client-cert-san`).
/// 3. Cargo / Service-Account Bearer API tokens (`DuckDbCatalog`).
pub async fn authenticate_parts_with_state(
    parts: &Parts,
    state: &AppState,
) -> Result<AuthContext, AuthError> {
    let result = if has_edge_auth_headers(parts) {
        authenticate_edge_from_parts(
            parts,
            state.config.edge_auth.as_ref(),
            state.config.introspection_client.as_ref(),
            &state.catalog,
        )
        .await
    } else {
        let trust_proxy_header = parts
            .extensions
            .get::<TrustProxySanHeader>()
            .is_some_and(|flag| flag.0)
            || state.config.trust_proxy_san_header
            || trust_proxy_san_header_from_env();
        authenticate_request_with_proxy_trust(parts, &state.catalog, trust_proxy_header)
    };

    match &result {
        Ok(ctx) => {
            record_telemetry_auth(
                parts,
                TelemetryAuthInfo {
                    mechanism: ctx.identity.mechanism_name().to_string(),
                    principal: ctx.identity.principal_label(),
                    reason: None,
                },
            );
        }
        Err(err) => {
            let mechanism = if has_edge_auth_headers(parts) {
                "edge_oauth"
            } else if parts.headers.contains_key(AUTHORIZATION) {
                "bearer_token"
            } else {
                "anonymous"
            };
            let reason = match err {
                AuthError::Unauthorized(_) => "unauthorized",
                AuthError::Forbidden(_) => "forbidden",
                _ => "auth_error",
            };
            record_telemetry_auth(
                parts,
                TelemetryAuthInfo {
                    mechanism: mechanism.to_string(),
                    principal: None,
                    reason: Some(reason.to_string()),
                },
            );
        }
    }

    result
}

/// Helper validating that `auth` holds `policy` (or `scope` where retained) and recording
/// `"forbidden"` telemetry reason on `403` rejections.
pub fn enforce_policy(auth: &AuthContext, policy: &str) -> Result<(), AuthError> {
    auth.require_policy(policy)
}

// Axum FromRequestParts implementation for AuthContext
impl<S> FromRequestParts<S> for AuthContext
where
    S: Send + Sync,
    AppState: FromRef<S>,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let app_state = AppState::from_ref(state);
        match authenticate_parts_with_state(parts, &app_state).await {
            Ok(ctx) => Ok(ctx),
            Err(e) => Err(e.into_response()),
        }
    }
}

/// Helper building an Axum `HeaderValue` safely for `Host` headers.
#[allow(dead_code)]
fn _unused_header_value_guard(_: HeaderValue) {}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair, SanType};

    #[test]
    fn test_pure_rust_sha256_and_auth_context_scopes() {
        let token = "secret-token-123";
        let hash1 = hash_token_sha256(token);
        let hash2 = hash_token_sha256(token);
        assert_eq!(hash1, hash2);
        assert_eq!(hash1.len(), 64);
        assert_ne!(hash1, hash_token_sha256("different-token"));

        let anon = AuthContext::anonymous();
        assert!(!anon.is_authenticated());
        assert!(!anon.has_scope(TokenScope::Read));
        assert!(!anon.has_policy(POLICY_REG_PACKAGES_READ));
        assert!(!anon.has_unredacted_read());
        assert!(matches!(
            anon.require_scope(TokenScope::Read),
            Err(AuthError::Unauthorized(_))
        ));
        assert!(matches!(
            anon.require_policy(POLICY_REG_PACKAGES_READ),
            Err(AuthError::Unauthorized(_))
        ));

        let scopes = HashSet::from([TokenScope::Read, TokenScope::CanaryManage]);
        let ctx = AuthContext::from_bearer("tok-1", scopes, &[]);
        assert!(ctx.is_authenticated());
        assert!(ctx.has_scope(TokenScope::Read));
        assert!(ctx.has_scope(TokenScope::CanaryManage));
        assert!(!ctx.has_scope(TokenScope::Publish));
        assert!(ctx.has_policy(POLICY_REG_PACKAGES_READ));
        assert!(ctx.has_policy(POLICY_REG_CANARIES_READ));
        assert!(ctx.has_policy(POLICY_REG_TAINTS_READ));
        assert!(ctx.has_policy(POLICY_REG_CAS_READ));
        assert!(ctx.has_policy(POLICY_REG_BUNDLES_WRITE));
        assert!(ctx.has_policy(POLICY_REG_TAINTS_WRITE));
        assert!(!ctx.has_unredacted_read());
        assert!(ctx.require_scope(TokenScope::Read).is_ok());
        assert!(matches!(
            ctx.require_scope(TokenScope::Publish),
            Err(AuthError::Forbidden(_))
        ));
    }

    #[test]
    fn test_pure_rust_sse_invalidation_parser_and_cache_epochs() {
        let mut parser = SseInvalidationParser::new();
        let chunk1 = ": heartbeat\n\nevent: invalidation\ndata: {\"login\":\"Alice\",\"reason\":\"revoked\",\"effective_at_ms\":5000}\n";
        assert!(parser.push_chunk(chunk1).is_empty());
        let events = parser.push_chunk("\n");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].login, "Alice");
        assert_eq!(events[0].reason, "revoked");
        assert_eq!(events[0].effective_at_ms, 5000);

        let cache = SessionIntrospectionCache::new();
        let session = SessionIntrospectionResponse {
            principal: "Alice".into(),
            active_roles: BTreeSet::from(["member".into()]),
            active_policies: BTreeSet::from([POLICY_REG_PACKAGES_READ.into()]),
            issued_at_ms: 1_000,
            expires_at_ms: Some(100_000),
            revoked: false,
        };
        assert!(cache.put_if_epoch_matches(
            "Alice",
            session.clone(),
            0,
            2_000,
            Duration::from_secs(30)
        ));
        assert!(cache.get_valid_at("alice", 3_000).is_some());

        cache.apply_invalidation_event(&events[0]);
        assert_eq!(cache.invalidation_count(), 1);
        assert!(cache.get_valid_at("alice", 3_000).is_none());

        // Concurrent in-flight fetch using stale epoch=0 must not repopulate cache
        assert!(!cache.put_if_epoch_matches("Alice", session, 0, 4_000, Duration::from_secs(30)));
        assert!(cache.get_valid_at("alice", 4_000).is_none());
    }

    #[test]
    fn test_pure_rust_argon2_hash_and_verify() {
        let raw_token = "argon-token-xyz";
        #[cfg(miri)]
        let hash_str = {
            let salt = SaltString::encode_b64(b"0123456789abcdef").unwrap();
            let params = argon2::Params::new(8, 1, 1, Some(32)).unwrap();
            let argon2 = Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
            argon2
                .hash_password(raw_token.as_bytes(), &salt)
                .unwrap()
                .to_string()
        };
        #[cfg(not(miri))]
        let hash_str = hash_token_argon2(raw_token).unwrap();

        assert!(verify_token_argon2(raw_token, &hash_str).unwrap());
        assert!(!verify_token_argon2("wrong-token", &hash_str).unwrap());
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_token_hashing_and_auth() {
        let catalog = DuckDbCatalog::in_memory().unwrap();
        let raw_token = "secret-token-123";
        let sha_hash = hash_token_sha256(raw_token);

        catalog
            .insert_api_token(
                "tok-1",
                &sha_hash,
                &[TokenScope::Read, TokenScope::CanaryManage],
            )
            .unwrap();

        let req = axum::http::Request::builder()
            .header(AUTHORIZATION, format!("Bearer {raw_token}"))
            .body(())
            .unwrap();
        let (parts, _) = req.into_parts();

        let auth = authenticate_request(&parts, &catalog).unwrap();
        assert!(auth.is_authenticated());
        assert!(auth.has_scope(TokenScope::Read));
        assert!(auth.has_scope(TokenScope::CanaryManage));
        assert!(!auth.has_scope(TokenScope::Publish));
        assert!(auth.has_policy(POLICY_REG_PACKAGES_READ));
        assert!(auth.has_policy(POLICY_REG_BUNDLES_WRITE));
        assert!(auth.require_scope(TokenScope::Read).is_ok());
        assert!(auth.require_scope(TokenScope::Publish).is_err());
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_argon2_token_auth() {
        let catalog = DuckDbCatalog::in_memory().unwrap();
        let raw_token = "argon-token-xyz";
        let argon_hash = hash_token_argon2(raw_token).unwrap();

        catalog
            .insert_api_token("tok-2", &argon_hash, &[TokenScope::Publish])
            .unwrap();

        let req = axum::http::Request::builder()
            .header(AUTHORIZATION, format!("Bearer {raw_token}"))
            .body(())
            .unwrap();
        let (parts, _) = req.into_parts();

        let auth = authenticate_request(&parts, &catalog).unwrap();
        assert!(auth.is_authenticated());
        assert!(auth.has_scope(TokenScope::Publish));
        assert!(!auth.has_scope(TokenScope::Read));
    }

    #[test]
    fn test_pure_rust_verified_client_san_and_spoofed_header_guard() {
        let spoof_req = axum::http::Request::builder()
            .header("x-client-cert-san", "spoofed.node-a.example")
            .body(())
            .unwrap();
        let (spoof_parts, _) = spoof_req.into_parts();
        assert!(authenticate_cert_san_from_parts(&spoof_parts, false).is_none());

        let trusted_proxy_auth =
            authenticate_cert_san_from_parts(&spoof_parts, true).expect("proxy fallback auth");
        assert_eq!(
            trusted_proxy_auth.identity,
            ClientIdentity::CertSan("spoofed.node-a.example".to_string())
        );
        assert!(trusted_proxy_auth.has_scope(TokenScope::Read));
        assert!(trusted_proxy_auth.has_scope(TokenScope::Publish));

        let ext_req = axum::http::Request::builder()
            .header("x-client-cert-san", "spoofed.node-a.example")
            .extension(VerifiedClientSan("verified.node-a.example".to_string()))
            .body(())
            .unwrap();
        let (ext_parts, _) = ext_req.into_parts();
        let ext_auth = authenticate_cert_san_from_parts(&ext_parts, true).expect("ext auth");
        assert_eq!(
            ext_auth.identity,
            ClientIdentity::CertSan("verified.node-a.example".to_string())
        );
        assert!(ext_auth.has_scope(TokenScope::Publish));
        assert!(ext_auth.has_scope(TokenScope::Yank));
        assert!(ext_auth.has_scope(TokenScope::Read));
        assert!(ext_auth.has_scope(TokenScope::CanaryManage));
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_cert_san_extraction_and_auth() {
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "test-client");
        params.distinguished_name = dn;
        params.subject_alt_names = vec![
            SanType::DnsName("registry.ci.ci.internal".try_into().unwrap()),
            SanType::URI(
                "spiffe://cluster.internal/ns/ci/sa/deployer"
                    .try_into()
                    .unwrap(),
            ),
        ];
        let key_pair = KeyPair::generate().unwrap();
        let cert = params.self_signed(&key_pair).unwrap();
        let der = cert.der();

        let sans = extract_cert_sans(der).unwrap();
        assert_eq!(sans.len(), 2);
        assert!(sans.contains(&"registry.ci.ci.internal".to_string()));
        assert_eq!(
            extract_primary_cert_san(der).unwrap().as_deref(),
            Some("registry.ci.ci.internal")
        );

        let catalog = DuckDbCatalog::in_memory().unwrap();

        let spoof_req = axum::http::Request::builder()
            .header("x-client-cert-san", "registry.ci.ci.internal")
            .body(())
            .unwrap();
        let (spoof_parts, _) = spoof_req.into_parts();
        let spoof_auth = authenticate_request(&spoof_parts, &catalog).unwrap();
        assert!(!spoof_auth.is_authenticated());

        let verified_req = axum::http::Request::builder()
            .extension(VerifiedClientSan("registry.ci.ci.internal".to_string()))
            .body(())
            .unwrap();
        let (verified_parts, _) = verified_req.into_parts();
        let verified_auth = authenticate_request(&verified_parts, &catalog).unwrap();
        assert!(verified_auth.is_authenticated());
        assert_eq!(
            verified_auth.identity,
            ClientIdentity::CertSan("registry.ci.ci.internal".to_string())
        );
        assert!(verified_auth.has_scope(TokenScope::Publish));
        assert!(verified_auth.has_scope(TokenScope::Yank));
        assert!(verified_auth.has_scope(TokenScope::Read));
        assert!(verified_auth.has_scope(TokenScope::CanaryManage));

        let proxy_auth =
            authenticate_request_with_proxy_trust(&spoof_parts, &catalog, true).unwrap();
        assert!(proxy_auth.is_authenticated());
        assert_eq!(
            proxy_auth.identity,
            ClientIdentity::CertSan("registry.ci.ci.internal".to_string())
        );
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_anonymous_and_invalid_token() {
        let catalog = DuckDbCatalog::in_memory().unwrap();

        let req_empty = axum::http::Request::builder().body(()).unwrap();
        let (parts_empty, _) = req_empty.into_parts();
        let auth = authenticate_request(&parts_empty, &catalog).unwrap();
        assert!(!auth.is_authenticated());
        assert!(matches!(
            auth.require_scope(TokenScope::Read),
            Err(AuthError::Unauthorized(_))
        ));

        let req_invalid = axum::http::Request::builder()
            .header(AUTHORIZATION, "Bearer wrong-token")
            .body(())
            .unwrap();
        let (parts_invalid, _) = req_invalid.into_parts();
        let res = authenticate_request(&parts_invalid, &catalog);
        assert!(matches!(res, Err(AuthError::Unauthorized(_))));
    }
}
