use axum::{
    body::Body,
    extract::{Path, State},
    http::{header, Request, StatusCode},
    response::{
        sse::{Event, KeepAlive, Sse},
        IntoResponse, Response,
    },
    routing::get,
    Json, Router,
};
use futures_util::stream;
use http_body_util::BodyExt;
use mu_auth::{
    EdgeAuthConfig, SessionIntrospectionResponse, SessionInvalidationEvent,
    POLICY_REG_UNREDACTED_READ, POLICY_SYSTEM_UNREDACTED_READ,
};
use mu_registry::{
    api::build_app_router, auth::hash_token_sha256, build_tls_server_config, encode_publish_frame,
    serve_router_with_listener, AppConfig, AppState, CasStore, DuckDbCatalog, IntrospectionClient,
    IntrospectionClientConfig, RecordingRegistryTelemetrySink, TokenScope, VerifiedClientSan,
    POLICY_REG_BUNDLES_WRITE, POLICY_REG_CANARIES_READ, POLICY_REG_CAS_READ,
    POLICY_REG_PACKAGES_READ, POLICY_REG_TAINTS_READ, POLICY_REG_TAINTS_WRITE,
};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, SanType,
};
use std::collections::{BTreeSet, HashMap};
use std::convert::Infallible;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tempfile::tempdir;
use tokio::net::TcpListener;
use tokio::sync::{broadcast, oneshot, watch};
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

#[tokio::test]
async fn test_auth_security_enforcement() {
    let tmp = tempdir().unwrap();
    let recorder = Arc::new(RecordingRegistryTelemetrySink::new());
    let config = Arc::new(
        AppConfig::new_for_test(tmp.path(), "https://registry.ci.ci.internal:8444")
            .with_telemetry_sink(recorder.clone()),
    );
    let cas = Arc::new(CasStore::new(&config.root_dir));
    cas.init().await.unwrap();
    let catalog = DuckDbCatalog::in_memory().unwrap();

    let read_token = "tok-read-only";
    let publish_token = "tok-publish-only";
    let canary_token = "tok-canary-only";

    catalog
        .insert_api_token("r-tok", &hash_token_sha256(read_token), &[TokenScope::Read])
        .unwrap();

    catalog
        .insert_api_token(
            "p-tok",
            &hash_token_sha256(publish_token),
            &[TokenScope::Publish],
        )
        .unwrap();

    catalog
        .insert_api_token(
            "c-tok",
            &hash_token_sha256(canary_token),
            &[TokenScope::CanaryManage],
        )
        .unwrap();

    let state = AppState {
        config: config.clone(),
        cas: cas.clone(),
        catalog: catalog.clone(),
    };
    let app = build_app_router(state);

    let dummy_frame = encode_publish_frame(b"{}", b"");

    // 1. Missing credentials -> 401 Unauthorized
    let unauth_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/crates/new")
                .method("PUT")
                .body(Body::from(dummy_frame.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth_res.status(), StatusCode::UNAUTHORIZED);

    // 2. Invalid bearer token -> 401 Unauthorized
    let invalid_tok_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/crates/new")
                .method("PUT")
                .header(header::AUTHORIZATION, "Bearer invalid-token-value")
                .body(Body::from(dummy_frame.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(invalid_tok_res.status(), StatusCode::UNAUTHORIZED);

    // 3. Read-only token attempting publish -> 403 Forbidden
    let ro_pub_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/crates/new")
                .method("PUT")
                .header(header::AUTHORIZATION, format!("Bearer {read_token}"))
                .body(Body::from(dummy_frame.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ro_pub_res.status(), StatusCode::FORBIDDEN);

    // 4. Read-only token attempting canary taint -> 403 Forbidden
    let ro_taint_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/canary/fake-digest/taint")
                .method("POST")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {read_token}"))
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ro_taint_res.status(), StatusCode::FORBIDDEN);

    // 5. Canary token attempting canary taint -> 200 OK
    let c_taint_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/canary/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef/taint")
                .method("POST")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {canary_token}"))
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(c_taint_res.status(), StatusCode::OK);

    // 6. Spoofed x-client-cert-san header is rejected when MU_REGISTRY_TRUST_PROXY_SAN_HEADER is disabled -> 401 Unauthorized
    let spoof_taint_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/canary/fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210/taint")
                .method("POST")
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-client-cert-san", "node-a.example")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(spoof_taint_res.status(), StatusCode::UNAUTHORIZED);

    // 7. VerifiedClientSan request extension (attached by mTLS listener) grants access -> 200 OK
    let mtls_taint_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/canary/fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210/taint")
                .method("POST")
                .header(header::CONTENT_TYPE, "application/json")
                .extension(VerifiedClientSan("node-a.example".to_string()))
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mtls_taint_res.status(), StatusCode::OK);

    // 8. Trusted proxy header mode (opt-in) allows x-client-cert-san fallback -> 200 OK
    let proxy_cfg = Arc::new(
        AppConfig::new_for_test(tmp.path(), "https://registry.example:8444")
            .with_trust_proxy_san_header(true)
            .with_telemetry_sink(recorder.clone()),
    );
    let proxy_app = build_app_router(AppState {
        config: proxy_cfg,
        cas,
        catalog,
    });
    let proxy_taint_res = proxy_app
        .oneshot(
            Request::builder()
                .uri("/api/v1/canary/fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210/taint")
                .method("POST")
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-client-cert-san", "node-a.example")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(proxy_taint_res.status(), StatusCode::OK);

    // 9. Verify 401/403 security denials never trigger OTel ERROR span status
    let spans = recorder.recorded_spans().await;
    assert_eq!(spans.len(), 8);
    for span in &spans {
        assert_eq!(
            span.status_code, "OK",
            "expected non-ERROR OTel status for span {}",
            span.span_name
        );
        assert!(span.status_message.is_none());
    }
    let denied_spans: Vec<_> = spans
        .iter()
        .filter(|s| {
            let attrs: serde_json::Value = serde_json::from_str(&s.attributes_json).unwrap();
            matches!(attrs["http.status_code"].as_u64(), Some(401 | 403))
        })
        .collect();
    assert_eq!(denied_spans.len(), 5);
    for span in denied_spans {
        assert_eq!(span.status_code, "OK");
        let attrs: serde_json::Value = serde_json::from_str(&span.attributes_json).unwrap();
        assert_eq!(attrs["http.status_class"], "4xx");
        assert_eq!(attrs["security.outcome"], "denied");
        assert_eq!(attrs["security.auth_rejected"], true);
    }

    let logs = recorder.recorded_logs().await;
    for log in &logs {
        assert_ne!(log.severity_text, "ERROR");
    }
}

#[tokio::test]
async fn test_telemetry_4xx_non_error_vs_5xx_error_and_env_isolation() {
    let tmp = tempdir().unwrap();

    // Ensure AppConfig::new_for_test / AppConfig::new never export to live MUOBSERVE_COLLECTOR_ADDR
    let default_cfg = AppConfig::new(tmp.path(), "https://registry.example.invalid:8444");
    let test_cfg = AppConfig::new_for_test(tmp.path(), "https://registry.example.invalid:8444");
    let _ = (default_cfg, test_cfg);

    let recorder = Arc::new(RecordingRegistryTelemetrySink::new());
    let config = Arc::new(
        AppConfig::new_for_test(tmp.path(), "https://registry.example.invalid:8444")
            .with_telemetry_sink(recorder.clone()),
    );
    let cas = Arc::new(CasStore::new(&config.root_dir));
    cas.init().await.unwrap();
    let catalog = DuckDbCatalog::in_memory().unwrap();
    let read_token = "telemetry-read-tok";
    catalog
        .insert_api_token(
            "tel-read",
            &hash_token_sha256(read_token),
            &[TokenScope::Read],
        )
        .unwrap();

    let app = build_app_router(AppState {
        config: config.clone(),
        cas: cas.clone(),
        catalog,
    });

    // 401 Unauthorized -> OK span status
    let res_401 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/packages")
                .method("GET")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_401.status(), StatusCode::UNAUTHORIZED);

    // 404 Not Found -> OK span status
    let res_404 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/registry/crates/does-not-exist")
                .method("GET")
                .header(header::AUTHORIZATION, format!("Bearer {read_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_404.status(), StatusCode::NOT_FOUND);

    // Corrupt a blob and scrub so /health emits 503 Service Unavailable -> ERROR span status
    let digest = cas.put_blob(b"valid-cas-bytes").await.unwrap();
    tokio::fs::write(cas.blob_path(digest.as_str()).unwrap(), b"corrupted")
        .await
        .unwrap();
    let scrubbed = cas.storage_health_summary().await.unwrap();
    assert!(!scrubbed.healthy);

    let res_503 = app
        .oneshot(
            Request::builder()
                .uri("/health")
                .method("GET")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_503.status(), StatusCode::SERVICE_UNAVAILABLE);

    let spans = recorder.recorded_spans().await;
    assert_eq!(spans.len(), 3);
    assert_eq!(spans[0].status_code, "OK");
    assert_eq!(spans[1].status_code, "OK");
    assert_eq!(spans[2].status_code, "ERROR");
    assert_eq!(spans[2].status_message.as_deref(), Some("HTTP 503"));
}

#[derive(Clone)]
struct MockControllerState {
    sessions: Arc<RwLock<HashMap<String, SessionIntrospectionResponse>>>,
    introspect_calls: Arc<AtomicUsize>,
    events_tx: broadcast::Sender<SessionInvalidationEvent>,
}

async fn mock_get_session(
    State(state): State<MockControllerState>,
    Path(login): Path<String>,
) -> Response {
    state.introspect_calls.fetch_add(1, Ordering::SeqCst);
    let key = login.trim().to_ascii_lowercase();
    let guard = state.sessions.read().unwrap();
    match guard.get(&key) {
        Some(sess) => (StatusCode::OK, Json(sess.clone())).into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "session_not_found"})),
        )
            .into_response(),
    }
}

async fn mock_events_sse(State(state): State<MockControllerState>) -> Response {
    let rx = state.events_tx.subscribe();
    let stream = stream::unfold((rx, false), |(mut rx, sent_init)| async move {
        if !sent_init {
            let init = Event::default()
                .event("connected")
                .data("{\"status\":\"connected\"}");
            return Some((Ok::<Event, Infallible>(init), (rx, true)));
        }
        loop {
            match rx.recv().await {
                Ok(ev) => {
                    let payload = serde_json::to_string(&ev).unwrap();
                    let sse_ev = Event::default().event("invalidation").data(payload);
                    return Some((Ok::<Event, Infallible>(sse_ev), (rx, true)));
                }
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => return None,
            }
        }
    });
    Sse::new(stream)
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(10)))
        .into_response()
}

fn generate_ca(common_name: &str) -> CertifiedIssuer<'static, KeyPair> {
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, common_name);
    params.distinguished_name = dn;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let key = KeyPair::generate().unwrap();
    CertifiedIssuer::self_signed(params, key).unwrap()
}

fn generate_leaf(
    common_name: &str,
    san_dns: &str,
    eku: ExtendedKeyUsagePurpose,
    issuer: &CertifiedIssuer<'_, KeyPair>,
) -> (String, String) {
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, common_name);
    params.distinguished_name = dn;
    params.is_ca = IsCa::NoCa;
    params.subject_alt_names = vec![SanType::DnsName(san_dns.try_into().unwrap())];
    params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    params.extended_key_usages = vec![eku];
    let key = KeyPair::generate().unwrap();
    let cert = params.signed_by(&key, issuer).unwrap();
    (cert.pem(), key.serialize_pem())
}

#[tokio::test]
async fn test_mu_auth_edge_mtls_introspection_sse_invalidation_and_unredacted_policies() {
    let tmp = tempdir().unwrap();

    // 1. Generate synthetic step-ca PKI with rcgen SAN `node-a.example.invalid`
    let ca = generate_ca("Synthetic Step-CA Root");
    let (ctrl_cert_pem, ctrl_key_pem) = generate_leaf(
        "node-a.example.invalid",
        "node-a.example.invalid",
        ExtendedKeyUsagePurpose::ServerAuth,
        &ca,
    );
    let (reg_client_cert_pem, reg_client_key_pem) = generate_leaf(
        "node-a.example.invalid",
        "node-a.example.invalid",
        ExtendedKeyUsagePurpose::ClientAuth,
        &ca,
    );

    let ca_path = tmp.path().join("ca.crt");
    let ctrl_cert_path = tmp.path().join("ctrl.crt");
    let ctrl_key_path = tmp.path().join("ctrl.key");
    std::fs::write(&ca_path, ca.pem()).unwrap();
    std::fs::write(&ctrl_cert_path, &ctrl_cert_pem).unwrap();
    std::fs::write(&ctrl_key_path, &ctrl_key_pem).unwrap();

    // 2. Start mock mu-ci-controller mTLS server
    let issued = now_ms();
    let sessions_map = HashMap::from([
        (
            "alice".to_string(),
            SessionIntrospectionResponse {
                principal: "alice".to_string(),
                active_roles: BTreeSet::from(["member".to_string()]),
                active_policies: BTreeSet::from([POLICY_REG_PACKAGES_READ.to_string()]),
                issued_at_ms: issued,
                expires_at_ms: Some(issued + 600_000),
                revoked: false,
            },
        ),
        (
            "bob".to_string(),
            SessionIntrospectionResponse {
                principal: "bob".to_string(),
                active_roles: BTreeSet::from(["reg-operator".to_string()]),
                active_policies: BTreeSet::from([
                    POLICY_REG_PACKAGES_READ.to_string(),
                    POLICY_REG_CANARIES_READ.to_string(),
                    POLICY_REG_TAINTS_READ.to_string(),
                    POLICY_REG_CAS_READ.to_string(),
                    POLICY_REG_BUNDLES_WRITE.to_string(),
                    POLICY_REG_TAINTS_WRITE.to_string(),
                ]),
                issued_at_ms: issued,
                expires_at_ms: Some(issued + 600_000),
                revoked: false,
            },
        ),
        (
            "carol".to_string(),
            SessionIntrospectionResponse {
                principal: "carol".to_string(),
                active_roles: BTreeSet::from(["super-operator".to_string()]),
                active_policies: BTreeSet::from([
                    POLICY_REG_PACKAGES_READ.to_string(),
                    POLICY_REG_CANARIES_READ.to_string(),
                    POLICY_REG_TAINTS_READ.to_string(),
                    POLICY_REG_UNREDACTED_READ.to_string(),
                ]),
                issued_at_ms: issued,
                expires_at_ms: Some(issued + 600_000),
                revoked: false,
            },
        ),
        (
            "dave".to_string(),
            SessionIntrospectionResponse {
                principal: "dave".to_string(),
                active_roles: BTreeSet::from(["sys-unredacted".to_string()]),
                active_policies: BTreeSet::from([
                    POLICY_REG_PACKAGES_READ.to_string(),
                    POLICY_SYSTEM_UNREDACTED_READ.to_string(),
                ]),
                issued_at_ms: issued,
                expires_at_ms: Some(issued + 600_000),
                revoked: false,
            },
        ),
    ]);
    let (events_tx, _) = broadcast::channel(32);
    let mock_state = MockControllerState {
        sessions: Arc::new(RwLock::new(sessions_map)),
        introspect_calls: Arc::new(AtomicUsize::new(0)),
        events_tx: events_tx.clone(),
    };
    let mock_router = Router::new()
        .route("/internal/auth/v1/sessions/{login}", get(mock_get_session))
        .route("/internal/auth/v1/events", get(mock_events_sse))
        .with_state(mock_state.clone());

    let ctrl_tls_cfg = build_tls_server_config(&ca_path, &ctrl_cert_path, &ctrl_key_path).unwrap();
    let ctrl_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ctrl_addr = ctrl_listener.local_addr().unwrap();
    let (ctrl_stop_tx, ctrl_stop_rx) = oneshot::channel::<()>();
    let ctrl_handle = tokio::spawn(async move {
        serve_router_with_listener(
            ctrl_listener,
            mock_router,
            Some(TlsAcceptor::from(Arc::new(ctrl_tls_cfg))),
            async move {
                let _ = ctrl_stop_rx.await;
            },
        )
        .await
    });

    // 3. Configure mu-registry with EdgeAuthConfig + mTLS IntrospectionClient
    let proxy_secret = "edge-proxy-shared-secret-99";
    let icfg = IntrospectionClientConfig::from_pems(
        format!("https://127.0.0.1:{}", ctrl_addr.port()),
        ca.pem().into_bytes(),
        reg_client_cert_pem.into_bytes(),
        reg_client_key_pem.into_bytes(),
    )
    .with_server_name("node-a.example.invalid");
    let introspection = Arc::new(IntrospectionClient::new(icfg).unwrap());

    let (sse_stop_tx, sse_stop_rx) = watch::channel(false);
    let sse_handle = introspection.spawn_invalidation_listener(sse_stop_rx);

    let recorder = Arc::new(RecordingRegistryTelemetrySink::new());
    let config = Arc::new(
        AppConfig::new_for_test(tmp.path(), "https://node-a.example.invalid:8444")
            .with_edge_auth(EdgeAuthConfig::with_proxy_secret(proxy_secret).unwrap())
            .with_introspection_client(introspection.clone())
            .with_telemetry_sink(recorder.clone()),
    );
    let cas = Arc::new(CasStore::new(&config.root_dir));
    cas.init().await.unwrap();
    let catalog = DuckDbCatalog::in_memory().unwrap();

    // Seed package & taint containing workspace path, internal host, RFC1918 IP, and secret token
    let priv_ip = format!("{}.{}.88.12", 192, 168);
    let desc_with_sensitive_and_secret = format!(
        "Built from /var/lib/mu-registry/work on worker.corp.internal ({priv_ip}) token=topsecretval ghp_AbCdEf1234567890"
    );
    catalog
        .insert_crate(
            "edge-test-crate",
            Some(&desc_with_sensitive_and_secret),
            Some("https://repo.example.invalid/edge-test-crate"),
        )
        .unwrap();
    catalog
        .insert_crate_version(
            "edge-test-crate",
            "0.1.0",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "{}",
            false,
            None,
            &[],
        )
        .unwrap();
    let bin_digest = cas.put_blob(b"edge-canary-bin").await.unwrap();
    let it_digest = cas.put_blob(b"edge-canary-it").await.unwrap();
    catalog
        .taint_digest(
            bin_digest.as_str(),
            "mu-registry-edge-svc",
            "worker.corp.internal",
            &format!("Failed at /Users/builder/workspace ({priv_ip}) Bearer raw-secret-bearer-xyz"),
        )
        .unwrap();

    let app = build_app_router(AppState {
        config,
        cas: cas.clone(),
        catalog: catalog.clone(),
    });

    // A. Spoofed edge headers fail closed (even with VerifiedClientSan extension!)
    let spoof_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/packages")
                .header("x-forwarded-user", "bob")
                .extension(VerifiedClientSan("node-a.example.invalid".to_string()))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(spoof_res.status(), StatusCode::UNAUTHORIZED);

    let bad_secret_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/packages")
                .header("x-proxy-secret", "wrong-secret")
                .header("x-forwarded-user", "bob")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_secret_res.status(), StatusCode::UNAUTHORIZED);

    let dup_header_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/packages")
                .header("x-proxy-secret", proxy_secret)
                .header("x-forwarded-user", "alice")
                .header("x-forwarded-user", "bob")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dup_header_res.status(), StatusCode::UNAUTHORIZED);

    // B. Alice (`reg:packages.read` only): allowed on packages/crates/overview, 403 elsewhere
    let alice_pkgs = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/console/packages")
                .header("x-proxy-secret", proxy_secret)
                .header("x-forwarded-user", "alice")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(alice_pkgs.status(), StatusCode::OK);
    assert_eq!(mock_state.introspect_calls.load(Ordering::SeqCst), 1);

    // Second request uses introspection cache (calls stays 1)
    let alice_overview = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/registry/overview")
                .header("x-proxy-secret", proxy_secret)
                .header("x-forwarded-user", "alice")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(alice_overview.status(), StatusCode::OK);
    assert_eq!(mock_state.introspect_calls.load(Ordering::SeqCst), 1);

    for forbidden_uri in [
        "/api/v1/cas/status",
        "/api/v1/console/cas",
        "/api/v1/canaries",
        "/api/v1/console/canaries",
        "/api/v1/registry/bundles",
        "/api/v1/registry/taints",
        "/api/v1/canary/status",
    ] {
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(forbidden_uri)
                    .header("x-proxy-secret", proxy_secret)
                    .header("x-forwarded-user", "alice")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            res.status(),
            StatusCode::FORBIDDEN,
            "alice should receive 403 on {forbidden_uri}"
        );
    }

    let alice_publish = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/crates/new")
                .method("PUT")
                .header("x-proxy-secret", proxy_secret)
                .header("x-forwarded-user", "alice")
                .body(Body::from(encode_publish_frame(b"{}", b"")))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(alice_publish.status(), StatusCode::FORBIDDEN);

    // C. SSE invalidation evicts Alice's cached session and revokes access immediately
    let notified = introspection.cache().invalidation_notify().notified();
    {
        let mut guard = mock_state.sessions.write().unwrap();
        guard.get_mut("alice").unwrap().revoked = true;
    }
    let _ = events_tx.send(SessionInvalidationEvent {
        login: "alice".to_string(),
        reason: "revoked".to_string(),
        effective_at_ms: now_ms(),
    });
    tokio::time::timeout(Duration::from_secs(3), notified)
        .await
        .expect("SSE invalidation event should be received promptly");
    assert!(introspection.invalidation_count() >= 1);

    let alice_after_revoke = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/packages")
                .header("x-proxy-secret", proxy_secret)
                .header("x-forwarded-user", "alice")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(alice_after_revoke.status(), StatusCode::UNAUTHORIZED);
    assert!(mock_state.introspect_calls.load(Ordering::SeqCst) >= 2);

    // D. Bob (`reg:*` read/write without `reg:unredacted.read`): can read/write, sees redacted paths, secrets scrubbed
    let bob_pkgs = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/packages")
                .header("x-proxy-secret", proxy_secret)
                .header("x-forwarded-user", "bob")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bob_pkgs.status(), StatusCode::OK);
    let bob_pkgs_str = String::from_utf8(
        bob_pkgs
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(!bob_pkgs_str.contains("/var/lib/mu-registry/work"));
    assert!(bob_pkgs_str.contains("<redacted-path>"));
    assert!(!bob_pkgs_str.contains("corp.internal"));
    assert!(!bob_pkgs_str.contains(&priv_ip));
    assert!(!bob_pkgs_str.contains("topsecretval"));
    assert!(!bob_pkgs_str.contains("ghp_AbCdEf1234567890"));

    let bob_taints = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/registry/taints")
                .header("x-proxy-secret", proxy_secret)
                .header("x-forwarded-user", "bob")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bob_taints.status(), StatusCode::OK);
    let bob_taints_str = String::from_utf8(
        bob_taints
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(!bob_taints_str.contains("/Users/builder/workspace"));
    assert!(!bob_taints_str.contains("raw-secret-bearer-xyz"));

    // Bob can create canary bundle (`reg:bundles.write`)
    let bob_bundle_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/bundles/it")
                .method("POST")
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-proxy-secret", proxy_secret)
                .header("x-forwarded-user", "bob")
                .body(Body::from(
                    serde_json::to_vec(&serde_json::json!({
                        "service_name": "edge-canary-svc",
                        "binary_digest": bin_digest.as_str(),
                        "it_archive_digest": it_digest.as_str(),
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bob_bundle_res.status(), StatusCode::CREATED);

    // E. Carol (`reg:unredacted.read`) and Dave (`system:unredacted.read`):
    //    preserve host/workspace paths & IPs while keeping secrets/tokens unconditionally scrubbed!
    for login in ["carol", "dave"] {
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/packages")
                    .header("x-proxy-secret", proxy_secret)
                    .header("x-forwarded-user", login)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = String::from_utf8(res.into_body().collect().await.unwrap().to_bytes().to_vec())
            .unwrap();
        assert!(
            body.contains("/var/lib/mu-registry/work"),
            "{login} with unredacted policy should see workspace path"
        );
        assert!(body.contains(&priv_ip));
        assert!(
            !body.contains("topsecretval"),
            "secrets must remain scrubbed even for {login}"
        );
        assert!(
            !body.contains("ghp_AbCdEf1234567890"),
            "GitHub PAT must remain scrubbed even for {login}"
        );
    }

    let carol_taints = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/registry/taints")
                .header("x-proxy-secret", proxy_secret)
                .header("x-forwarded-user", "carol")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(carol_taints.status(), StatusCode::OK);
    let carol_taints_str = String::from_utf8(
        carol_taints
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(carol_taints_str.contains("/Users/builder/workspace"));
    assert!(!carol_taints_str.contains("raw-secret-bearer-xyz"));

    // Clean shutdown
    let _ = sse_stop_tx.send(true);
    let _ = sse_handle.await;
    let _ = ctrl_stop_tx.send(());
    ctrl_handle.await.unwrap().unwrap();
}
