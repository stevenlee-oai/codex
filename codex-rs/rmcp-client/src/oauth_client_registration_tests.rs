use std::collections::HashMap;
use std::sync::Arc;

use anyhow::Result;
use axum::Json;
use axum::Router;
use axum::body::Bytes;
use axum::http::HeaderMap;
use axum::http::StatusCode;
use axum::routing::get;
use axum::routing::post;
use codex_config::McpOAuthClientRegistration;
use codex_config::types::AuthKeyringBackendKind;
use codex_config::types::OAuthCredentialsStoreMode;
use codex_exec_server::ReqwestHttpClient;
use codex_http_client::HttpClientFactory;
use codex_http_client::OutboundProxyPolicy;
use pretty_assertions::assert_eq;
use reqwest::Url;
use rmcp::transport::auth::OAuthState;
use serde_json::Value;
use serde_json::json;
use tokio::net::TcpListener;
use tokio::sync::Mutex;

use super::start_authorization;
use crate::oauth_http_client::OAuthHttpClientAdapter;
use crate::perform_oauth_login_return_url_with_http_client;

struct OAuthTestServer {
    base_url: String,
    registration_requests: Arc<Mutex<Vec<Value>>>,
    token_requests: Arc<Mutex<Vec<(HeaderMap, String)>>>,
}

enum CimdSupport {
    Absent,
    Unsupported,
    Supported,
}

enum DcrSupport {
    Absent,
    Supported,
}

async fn spawn_oauth_server(
    cimd_support: CimdSupport,
    auth_methods: Option<Vec<&str>>,
    dcr_support: DcrSupport,
) -> OAuthTestServer {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind OAuth test server");
    let addr = listener.local_addr().expect("read OAuth test server addr");
    let base_url = format!("http://{addr}");
    let mut metadata = json!({
        "authorization_endpoint": format!("{base_url}/oauth/authorize"),
        "token_endpoint": format!("{base_url}/oauth/token"),
        "code_challenge_methods_supported": ["S256"],
        "scopes_supported": ["read"],
    });
    match cimd_support {
        CimdSupport::Absent => {}
        CimdSupport::Unsupported => {
            metadata["client_id_metadata_document_supported"] = json!(false);
        }
        CimdSupport::Supported => {
            metadata["client_id_metadata_document_supported"] = json!(true);
        }
    }
    if let Some(auth_methods) = auth_methods {
        metadata["token_endpoint_auth_methods_supported"] = json!(auth_methods);
    }
    if matches!(dcr_support, DcrSupport::Supported) {
        metadata["registration_endpoint"] = json!(format!("{base_url}/oauth/register"));
    }

    let registration_requests = Arc::new(Mutex::new(Vec::new()));
    let registration_requests_handler = Arc::clone(&registration_requests);
    let token_requests = Arc::new(Mutex::new(Vec::new()));
    let token_requests_handler = Arc::clone(&token_requests);
    let path_scoped_metadata = metadata.clone();
    let app = Router::new()
        .route(
            "/.well-known/oauth-authorization-server/mcp",
            get(move || {
                let metadata = path_scoped_metadata.clone();
                async move { Json(metadata) }
            }),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(move || {
                let metadata = metadata.clone();
                async move { Json(metadata) }
            }),
        )
        .route(
            "/oauth/register",
            post(move |Json(request): Json<Value>| {
                let registration_requests = Arc::clone(&registration_requests_handler);
                async move {
                    let redirect_uris = request["redirect_uris"].clone();
                    registration_requests.lock().await.push(request);
                    Json(json!({
                        "client_id": "dcr-client",
                        "redirect_uris": redirect_uris,
                    }))
                }
            }),
        )
        .route(
            "/oauth/token",
            post(move |headers: HeaderMap, body: Bytes| {
                let token_requests = Arc::clone(&token_requests_handler);
                async move {
                    token_requests.lock().await.push((
                        headers,
                        String::from_utf8(body.to_vec()).expect("token request should be UTF-8"),
                    ));
                    (
                        StatusCode::BAD_REQUEST,
                        Json(json!({"error": "invalid_grant"})),
                    )
                }
            }),
        );

    tokio::spawn(async move {
        axum::serve(listener, app)
            .await
            .expect("serve OAuth test server");
    });

    OAuthTestServer {
        base_url,
        registration_requests,
        token_requests,
    }
}

async fn authorization_query(
    server: &OAuthTestServer,
    redirect_uri: &str,
    oauth_client_id: Option<&str>,
    client_registration: McpOAuthClientRegistration,
) -> (OAuthState, HashMap<String, String>) {
    let oauth_state =
        start_test_authorization(server, redirect_uri, oauth_client_id, client_registration)
            .await
            .expect("start OAuth authorization");
    let authorization_url = oauth_state
        .get_authorization_url()
        .await
        .expect("read authorization URL");
    let query = Url::parse(&authorization_url)
        .expect("authorization URL should parse")
        .query_pairs()
        .into_owned()
        .collect();

    (oauth_state, query)
}

async fn start_test_authorization(
    server: &OAuthTestServer,
    redirect_uri: &str,
    oauth_client_id: Option<&str>,
    client_registration: McpOAuthClientRegistration,
) -> Result<OAuthState> {
    start_authorization(
        &format!("{}/mcp", server.base_url),
        Arc::new(OAuthHttpClientAdapter::new(
            Arc::new(ReqwestHttpClient::new(HttpClientFactory::new(
                OutboundProxyPolicy::ReqwestDefault,
            ))),
            reqwest::header::HeaderMap::new(),
        )),
        &["read"],
        redirect_uri,
        "abc123ABC_-x",
        oauth_client_id,
        client_registration,
    )
    .await
}

async fn spawn_public_oauth_server(dcr_support: DcrSupport) -> OAuthTestServer {
    spawn_oauth_server(CimdSupport::Supported, Some(vec!["none"]), dcr_support).await
}

#[tokio::test]
async fn automatic_registration_prefers_public_native_cimd() {
    let server = spawn_oauth_server(
        CimdSupport::Supported,
        Some(vec!["private_key_jwt", "none"]),
        DcrSupport::Supported,
    )
    .await;
    let redirect_uri = "http://127.0.0.1:43123/callback/abc123ABC_-x";
    let (_, query) = authorization_query(
        &server,
        redirect_uri,
        /*oauth_client_id*/ None,
        McpOAuthClientRegistration::Auto,
    )
    .await;

    assert_eq!(
        query.get("client_id").map(String::as_str),
        Some("https://chatgpt.com/oauth/codex/abc123ABC_-x/client.json")
    );
    assert_eq!(
        query.get("redirect_uri").map(String::as_str),
        Some(redirect_uri)
    );
    assert_eq!(
        query.get("code_challenge_method").map(String::as_str),
        Some("S256")
    );
    assert!(!query["code_challenge"].is_empty());
    assert!(server.registration_requests.lock().await.is_empty());
}

#[tokio::test]
async fn automatic_registration_uses_dcr_when_cimd_metadata_is_absent_or_incompatible() {
    for (cimd_support, auth_methods) in [
        (CimdSupport::Absent, Some(vec!["none"])),
        (CimdSupport::Unsupported, Some(vec!["none"])),
        (CimdSupport::Supported, None),
        (CimdSupport::Supported, Some(vec!["private_key_jwt"])),
    ] {
        let server = spawn_oauth_server(cimd_support, auth_methods, DcrSupport::Supported).await;
        let redirect_uri = "http://localhost:43123/callback/abc123ABC_-x";
        let (_, query) = authorization_query(
            &server,
            redirect_uri,
            /*oauth_client_id*/ None,
            McpOAuthClientRegistration::Auto,
        )
        .await;

        assert_eq!(
            query.get("client_id").map(String::as_str),
            Some("dcr-client")
        );
        let registrations = server.registration_requests.lock().await;
        assert_eq!(registrations.len(), 1);
        assert_eq!(
            registrations[0],
            json!({
                "application_type": "native",
                "client_name": "Codex",
                "grant_types": ["authorization_code", "refresh_token"],
                "redirect_uris": [redirect_uri],
                "response_types": ["code"],
                "scope": "read",
                "token_endpoint_auth_method": "none",
            })
        );
    }
}

#[tokio::test]
async fn explicit_dcr_overrides_advertised_cimd() {
    let server = spawn_public_oauth_server(DcrSupport::Supported).await;
    let (_, query) = authorization_query(
        &server,
        "http://127.0.0.1:43123/callback/abc123ABC_-x",
        /*oauth_client_id*/ None,
        McpOAuthClientRegistration::Dcr,
    )
    .await;

    assert_eq!(
        query.get("client_id").map(String::as_str),
        Some("dcr-client")
    );
    assert_eq!(server.registration_requests.lock().await.len(), 1);
}

#[tokio::test]
async fn explicit_cimd_does_not_require_dcr() {
    let server = spawn_public_oauth_server(DcrSupport::Absent).await;
    let (_, query) = authorization_query(
        &server,
        "http://localhost:43123/callback/abc123ABC_-x",
        /*oauth_client_id*/ None,
        McpOAuthClientRegistration::Cimd,
    )
    .await;

    assert_eq!(
        query.get("client_id").map(String::as_str),
        Some("https://chatgpt.com/oauth/codex/abc123ABC_-x/client.json")
    );
    assert!(server.registration_requests.lock().await.is_empty());
}

#[tokio::test]
async fn explicit_cimd_rejects_incompatible_metadata_without_dcr() {
    let server = spawn_oauth_server(
        CimdSupport::Supported,
        Some(vec!["private_key_jwt"]),
        DcrSupport::Supported,
    )
    .await;
    let error = start_test_authorization(
        &server,
        "http://127.0.0.1:43123/callback/abc123ABC_-x",
        /*oauth_client_id*/ None,
        McpOAuthClientRegistration::Cimd,
    )
    .await
    .err()
    .expect("incompatible CIMD metadata should fail");

    assert!(
        error
            .to_string()
            .contains("token endpoint auth method `none`")
    );
    assert!(server.registration_requests.lock().await.is_empty());
}

#[tokio::test]
async fn explicit_cimd_rejects_custom_callback_without_dcr() {
    let server = spawn_public_oauth_server(DcrSupport::Supported).await;
    for redirect_uri in [
        "https://callbacks.example.com/oauth/callback/abc123ABC_-x",
        "http://127.0.0.1/callback/abc123ABC_-x",
        "http://127.0.0.1:0/callback/abc123ABC_-x",
        "http://127.0.0.1:43123/callback/wrong-id",
        "http://[::1]:43123/callback/abc123ABC_-x",
    ] {
        let error = start_test_authorization(
            &server,
            redirect_uri,
            /*oauth_client_id*/ None,
            McpOAuthClientRegistration::Cimd,
        )
        .await
        .err()
        .expect("non-native callback should be incompatible with CIMD");

        assert!(error.to_string().contains("ephemeral loopback callback"));
    }
    assert!(server.registration_requests.lock().await.is_empty());
}

#[tokio::test]
async fn automatic_registration_fails_when_neither_cimd_nor_dcr_is_available() {
    let server = spawn_oauth_server(
        CimdSupport::Unsupported,
        Some(vec!["none"]),
        DcrSupport::Absent,
    )
    .await;
    let error = start_test_authorization(
        &server,
        "http://127.0.0.1:43123/callback/abc123ABC_-x",
        /*oauth_client_id*/ None,
        McpOAuthClientRegistration::Auto,
    )
    .await
    .err()
    .expect("missing CIMD and DCR should fail");

    assert!(
        error
            .to_string()
            .contains("does not support public-client CIMD or Dynamic Client Registration")
    );
    assert!(server.registration_requests.lock().await.is_empty());
}

#[tokio::test]
async fn configured_client_id_takes_precedence_over_registration_strategy() {
    let server = spawn_public_oauth_server(DcrSupport::Supported).await;
    let (_, query) = authorization_query(
        &server,
        "https://callbacks.example.com/oauth/callback/abc123ABC_-x",
        Some("eci-prd-pub-codex-123"),
        McpOAuthClientRegistration::Dcr,
    )
    .await;

    assert_eq!(
        query.get("client_id").map(String::as_str),
        Some("eci-prd-pub-codex-123")
    );
    assert!(server.registration_requests.lock().await.is_empty());
}

#[tokio::test]
async fn automatic_registration_downgrades_custom_callback_to_dcr_before_authorization() {
    let server = spawn_public_oauth_server(DcrSupport::Supported).await;
    let (_, query) = authorization_query(
        &server,
        "https://callbacks.example.com/oauth/callback/abc123ABC_-x",
        /*oauth_client_id*/ None,
        McpOAuthClientRegistration::Auto,
    )
    .await;

    assert_eq!(
        query.get("client_id").map(String::as_str),
        Some("dcr-client")
    );
    assert_eq!(server.registration_requests.lock().await.len(), 1);
}

#[tokio::test]
async fn cimd_state_and_token_failures_never_downgrade_to_dcr() {
    let server = spawn_public_oauth_server(DcrSupport::Supported).await;
    let redirect_uri = "http://127.0.0.1:43123/callback/abc123ABC_-x";
    let (mut oauth_state, _) = authorization_query(
        &server,
        redirect_uri,
        /*oauth_client_id*/ None,
        McpOAuthClientRegistration::Auto,
    )
    .await;
    oauth_state
        .handle_callback("authorization-code", "wrong-state")
        .await
        .expect_err("invalid state should fail before token exchange");
    assert!(server.token_requests.lock().await.is_empty());
    assert!(server.registration_requests.lock().await.is_empty());

    let (mut oauth_state, query) = authorization_query(
        &server,
        redirect_uri,
        /*oauth_client_id*/ None,
        McpOAuthClientRegistration::Auto,
    )
    .await;
    oauth_state
        .handle_callback("authorization-code", &query["state"])
        .await
        .expect_err("token exchange should fail");

    {
        let token_requests = server.token_requests.lock().await;
        assert_eq!(token_requests.len(), 1);
        let (headers, body) = &token_requests[0];
        assert!(!headers.contains_key("authorization"));
        assert!(body.contains("grant_type=authorization_code"));
        assert!(body.contains("code_verifier="));
        assert!(body.contains(
            "client_id=https%3A%2F%2Fchatgpt.com%2Foauth%2Fcodex%2Fabc123ABC_-x%2Fclient.json"
        ));
    }
    assert!(server.registration_requests.lock().await.is_empty());
}

#[tokio::test]
async fn cimd_provider_callback_errors_never_downgrade_to_dcr() {
    for provider_error in ["access_denied", "invalid_scope"] {
        let server = spawn_public_oauth_server(DcrSupport::Supported).await;
        let handle = perform_oauth_login_return_url_with_http_client(
            "test-mcp",
            &format!("{}/mcp", server.base_url),
            OAuthCredentialsStoreMode::File,
            AuthKeyringBackendKind::Direct,
            /*http_headers*/ None,
            /*env_http_headers*/ None,
            &["read".to_string()],
            /*oauth_client_id*/ None,
            McpOAuthClientRegistration::Auto,
            /*oauth_resource*/ None,
            /*timeout_secs*/ Some(10),
            /*callback_port*/ None,
            /*callback_url*/ None,
            Arc::new(ReqwestHttpClient::new(HttpClientFactory::new(
                OutboundProxyPolicy::ReqwestDefault,
            ))),
        )
        .await
        .expect("start OAuth login");
        let authorization_url =
            Url::parse(handle.authorization_url()).expect("authorization URL should parse");
        let redirect_uri = authorization_url
            .query_pairs()
            .find_map(|(key, value)| (key == "redirect_uri").then(|| value.into_owned()))
            .expect("authorization URL should include redirect_uri");
        let mut callback_url = Url::parse(&redirect_uri).expect("redirect URI should parse");
        callback_url
            .query_pairs_mut()
            .append_pair("error", provider_error)
            .append_pair("error_description", "provider rejected the request");

        let response = reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("build callback client")
            .get(callback_url)
            .send()
            .await
            .expect("send OAuth callback");
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let error = handle
            .wait()
            .await
            .expect_err("provider error should fail login");
        assert!(error.to_string().contains(provider_error));
        assert!(server.token_requests.lock().await.is_empty());
        assert!(server.registration_requests.lock().await.is_empty());
    }
}
