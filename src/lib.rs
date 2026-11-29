//! mu-registry - Pluggable Artifact & Package Registry

pub mod api;
pub mod auth;
pub mod config;
pub mod frontend;
pub mod server;
pub mod storage;
pub mod telemetry;

pub use api::build_app_router;
pub use api::canary::AppState;
pub use auth::{
    authenticate_parts_with_state, authenticate_request, authenticate_request_with_proxy_trust,
    build_tls_server_config, enforce_policy, extract_cert_sans, extract_primary_cert_san,
    hash_token_argon2, hash_token_sha256, trust_proxy_san_header_from_env, AuthContext, AuthError,
    ClientIdentity, IntrospectionClient, IntrospectionClientConfig, IntrospectionTlsMaterial,
    PeerIp, SessionIntrospectionCache, SseInvalidationParser, VerifiedClientSan,
    POLICY_REG_BUNDLES_WRITE, POLICY_REG_CANARIES_READ, POLICY_REG_CAS_READ,
    POLICY_REG_PACKAGES_READ, POLICY_REG_TAINTS_READ, POLICY_REG_TAINTS_WRITE,
};
pub use config::AppConfig;
pub use frontend::cargo::{cargo_index_relative_path, encode_publish_frame, CargoSparseFrontend};
pub use frontend::{Maven2Frontend, NuGetV3Frontend, RegistryFrontend};
pub use server::{
    build_listener_tls_acceptor, extract_verified_client_san, prepare_mtls_request,
    serve_router_with_listener, spawn_periodic_cas_scrub, DEFAULT_CAS_SCRUB_INTERVAL,
};
pub use storage::{
    list_public_packages, sanitize_node_alias, sanitize_public_text, sanitize_registry_text,
    scrub_secrets, validate_w3c_trace_id, ApiTokenRecord, CanaryBundleRecord, CanaryStatusSummary,
    CasScrubSnapshot, CasStorage, CasStorageHealthSummary, CasStorageSummary, CasStore, Catalog,
    CatalogError, CatalogOverviewCounts, CrateDepRecord, CrateRecord, CrateVersionRecord,
    DuckDbCatalog, PublicCrateDetail, PublicCrateVersionDetail, PublicPackageSummary,
    RegistrySseEvent, Sha256Digest, StorageError, TaintRecord, TaintedDigestRecord, TokenScope,
};
pub use telemetry::{
    classify_registry_operation, http_status_class, registry_telemetry_middleware,
    security_outcome_for_status, span_status_for_http_code, MuObserveRegistrySink,
    RecordingRegistryTelemetrySink, RegistryTelemetrySink, TelemetryAuthInfo,
    REGISTRY_SERVICE_NAME,
};
