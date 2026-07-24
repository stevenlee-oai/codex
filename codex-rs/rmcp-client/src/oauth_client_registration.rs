use std::sync::Arc;

use anyhow::Result;
use anyhow::bail;
use codex_config::McpOAuthClientRegistration;
use reqwest::Url;
use rmcp::transport::AuthorizationManager;
use rmcp::transport::AuthorizationSession;
use rmcp::transport::auth::OAuthClientConfig;
use rmcp::transport::auth::OAuthHttpClient;
use rmcp::transport::auth::OAuthState;

pub(crate) async fn start_authorization(
    server_url: &str,
    http_client: Arc<dyn OAuthHttpClient>,
    scopes: &[&str],
    redirect_uri: &str,
    callback_id: &str,
    oauth_client_id: Option<&str>,
    client_registration: McpOAuthClientRegistration,
) -> Result<OAuthState> {
    let mut auth_manager =
        AuthorizationManager::new_with_oauth_http_client(server_url, http_client).await?;
    let metadata = auth_manager.discover_metadata().await?;

    if let Some(oauth_client_id) = oauth_client_id.filter(|client_id| !client_id.trim().is_empty())
    {
        auth_manager.set_metadata(metadata);
        auth_manager.configure_client(
            OAuthClientConfig::new(oauth_client_id, redirect_uri)
                .with_scopes(scopes.iter().map(|scope| (*scope).to_string()).collect()),
        )?;
        let auth_url = auth_manager.get_authorization_url(scopes).await?;

        return Ok(OAuthState::Session(
            AuthorizationSession::for_scope_upgrade(auth_manager, auth_url, redirect_uri),
        ));
    }

    let cimd_supported = metadata
        .additional_fields
        .get("client_id_metadata_document_supported")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
        && metadata
            .additional_fields
            .get("token_endpoint_auth_methods_supported")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|methods| methods.iter().any(|method| method.as_str() == Some("none")));
    let dcr_supported = metadata.registration_endpoint.is_some();

    let parsed_redirect_uri = Url::parse(redirect_uri)?;
    let native_redirect_supported = parsed_redirect_uri.scheme() == "http"
        && matches!(
            parsed_redirect_uri.host_str(),
            Some("127.0.0.1" | "localhost")
        )
        && parsed_redirect_uri.port().is_some_and(|port| port > 0)
        && parsed_redirect_uri.path() == format!("/callback/{callback_id}")
        && parsed_redirect_uri.query().is_none()
        && parsed_redirect_uri.fragment().is_none()
        && parsed_redirect_uri.username().is_empty()
        && parsed_redirect_uri.password().is_none();

    let use_cimd = match client_registration {
        McpOAuthClientRegistration::Auto => {
            if cimd_supported && native_redirect_supported {
                true
            } else if dcr_supported {
                false
            } else if cimd_supported {
                bail!(
                    "MCP OAuth CIMD requires an ephemeral loopback callback at `/callback/{callback_id}`, and the authorization server does not advertise a registration endpoint"
                );
            } else {
                bail!(
                    "MCP authorization server does not support public-client CIMD or Dynamic Client Registration"
                );
            }
        }
        McpOAuthClientRegistration::Cimd => {
            if !cimd_supported {
                bail!(
                    "MCP authorization server does not advertise CIMD with token endpoint auth method `none`"
                );
            }
            if !native_redirect_supported {
                bail!(
                    "MCP OAuth CIMD requires an ephemeral loopback callback at `/callback/{callback_id}`"
                );
            }
            true
        }
        McpOAuthClientRegistration::Dcr => {
            if !dcr_supported {
                bail!("MCP authorization server does not advertise a registration endpoint");
            }
            false
        }
    };

    let client_metadata_url =
        use_cimd.then(|| format!("https://chatgpt.com/oauth/codex/{callback_id}/client.json"));
    auth_manager.set_metadata(metadata);
    let session = AuthorizationSession::new(
        auth_manager,
        scopes,
        redirect_uri,
        Some("Codex"),
        client_metadata_url.as_deref(),
    )
    .await?;

    Ok(OAuthState::Session(session))
}

#[cfg(test)]
#[path = "oauth_client_registration_tests.rs"]
mod tests;
