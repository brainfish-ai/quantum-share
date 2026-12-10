//! Portable nudge system for Slack request flows
//!
//! Sends reminder DMs when recipients haven't clicked "Receive" or opened secrets.
//! Runs on Cron Trigger (Worker) or tokio interval (self-hosted).

#[cfg(not(target_arch = "wasm32"))]
use crate::error::ApiError;
#[cfg(not(target_arch = "wasm32"))]
use crate::slack::{sign_request_flow_token, RequestTokenPurpose};
use crate::{backend::Backend, slack::router_support::SlackBackend};
#[cfg(not(target_arch = "wasm32"))]
use serde::Serialize;
use tracing::{debug, warn};

pub use crate::backend::Result;

#[cfg(not(target_arch = "wasm32"))]
#[derive(Serialize)]
struct NudgeMessage {
    channel: String,
    text: String,
    thread_ts: Option<String>,
    unfurl_links: bool,
    unfurl_media: bool,
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(serde::Deserialize)]
struct NudgeResponse {
    ok: bool,
    error: Option<String>,
}

/// Send one nudge to a Slack user in a DM thread
#[cfg(not(target_arch = "wasm32"))]
async fn send_nudge(
    bot_token: &str,
    channel: &str,
    thread_ts: &str,
    text: &str,
    api_base_url: &str,
) -> Result<()> {
    let client = reqwest::Client::new();
    let response: NudgeResponse = client
        .post(format!("{}/chat.postMessage", api_base_url))
        .header("Authorization", format!("Bearer {}", bot_token))
        .header("Content-Type", "application/json; charset=utf-8")
        .json(&NudgeMessage {
            channel: channel.to_string(),
            text: text.to_string(),
            thread_ts: Some(thread_ts.to_string()),
            unfurl_links: false,
            unfurl_media: false,
        })
        .send()
        .await
        .map_err(|e| ApiError::internal(format!("slack api error: {e}")))?
        .json()
        .await
        .map_err(|e| ApiError::internal(format!("slack response parse error: {e}")))?;

    if !response.ok {
        return Err(ApiError::Unavailable(
            "slack_error",
            response
                .error
                .unwrap_or_else(|| "failed to send nudge".into()),
        ));
    }

    Ok(())
}

/// Process nudges for flows that need them
pub async fn process_nudges<B: Backend + SlackBackend>(
    backend: &B,
    #[cfg_attr(target_arch = "wasm32", allow(unused_variables))]
    slack_config: &crate::slack::SlackConfig,
    #[cfg_attr(target_arch = "wasm32", allow(unused_variables))] public_url: &str,
) -> Result<usize> {
    let now = backend.now();
    let flows = backend.find_slack_flows_needing_nudge(now, 50).await?;

    if flows.is_empty() {
        return Ok(0);
    }

    debug!("Processing {} nudges", flows.len());
    #[cfg(not(target_arch = "wasm32"))]
    let mut sent = 0;
    #[cfg(target_arch = "wasm32")]
    let sent = 0;

    for flow in flows {
        // Check if flow has expired while in SecretReady state
        // If so, mark as Expired and send receipt instead of nudge
        if flow.state == quantum_share_core::types::SlackRequestState::SecretReady
            && flow.expires_at <= now
        {
            #[cfg(not(target_arch = "wasm32"))]
            {
                // Mark as Expired
                let updated = backend
                    .update_slack_request_flow_state(
                        &flow.request_id,
                        quantum_share_core::types::SlackRequestState::SecretReady,
                        quantum_share_core::types::SlackRequestState::Expired,
                        None,
                        None,
                    )
                    .await;

                if let Ok(true) = updated {
                    // Get workspace install and send expiry receipt
                    if let (Ok(Some(install)), Some(channel), Some(ts)) = (
                        backend.get_workspace_install(&flow.team_id).await,
                        flow.sender_dm_channel.as_ref(),
                        flow.sender_dm_ts.as_ref(),
                    ) {
                        if let Ok(bot_token) = crate::slack::decrypt_token(
                            &install.encrypted_bot_token,
                            &flow.team_id,
                            &slack_config.token_encryption_key,
                        ) {
                            let _ = send_nudge(
                                &bot_token,
                                channel,
                                ts,
                                &format!(
                                    "Your secret for <@{}> expired unopened",
                                    flow.recipient_slack_user_id
                                ),
                                &slack_config.api_base_url,
                            )
                            .await;
                        }
                    }
                }
            }
            continue;
        }

        // Mark as nudged first (atomic check-and-set)
        let marked = match backend
            .mark_slack_request_flow_nudged(&flow.request_id)
            .await
        {
            Ok(marked) => marked,
            Err(e) => {
                warn!("Failed to mark flow {} as nudged: {:?}", flow.request_id, e);
                continue;
            }
        };

        // If already marked by another process, skip this flow
        if !marked {
            debug!("Flow {} already nudged by another process", flow.request_id);
            continue;
        }

        // Get workspace install
        #[cfg(not(target_arch = "wasm32"))]
        let install = match backend.get_workspace_install(&flow.team_id).await {
            Ok(Some(i)) => i,
            Ok(None) => {
                debug!(
                    "Workspace {} no longer installed, skipping nudge",
                    flow.team_id
                );
                continue;
            }
            Err(e) => {
                warn!("Failed to get workspace install: {:?}", e);
                continue;
            }
        };
        #[cfg(target_arch = "wasm32")]
        let _install = backend.get_workspace_install(&flow.team_id).await;

        // Decrypt bot token
        #[cfg(not(target_arch = "wasm32"))]
        let bot_token = match crate::slack::decrypt_token(
            &install.encrypted_bot_token,
            &flow.team_id,
            &slack_config.token_encryption_key,
        ) {
            Ok(t) => t,
            Err(e) => {
                warn!("Failed to decrypt bot token: {:?}", e);
                continue;
            }
        };
        #[cfg(target_arch = "wasm32")]
        let _bot_token = ();

        // Send nudge based on state
        #[cfg(not(target_arch = "wasm32"))]
        {
            let result = match flow.state {
                quantum_share_core::types::SlackRequestState::Created => {
                    // Nudge recipient to click "Receive securely"
                    if let (Some(channel), Some(ts)) = (
                        flow.recipient_dm_channel.as_ref(),
                        flow.recipient_dm_ts.as_ref(),
                    ) {
                        send_nudge(
                            &bot_token,
                            channel,
                            ts,
                            "👋 Reminder: Click the button above to securely receive your secret.",
                            &slack_config.api_base_url,
                        )
                        .await
                    } else {
                        debug!(
                            "Flow {} missing recipient DM info, skipping nudge",
                            flow.request_id
                        );
                        continue;
                    }
                }
                quantum_share_core::types::SlackRequestState::SecretReady => {
                    // Nudge recipient to open the secret
                    if let (Some(channel), Some(ts)) = (
                        flow.recipient_dm_channel.as_ref(),
                        flow.recipient_dm_ts.as_ref(),
                    ) {
                        // Generate new open token for the button
                        let expiry_secs = flow.expires_at - now;
                        let open_token = match sign_request_flow_token(
                            slack_config,
                            &flow.request_id,
                            &flow.team_id,
                            &flow.recipient_slack_user_id,
                            RequestTokenPurpose::Open,
                            expiry_secs,
                        ) {
                            Ok(t) => t,
                            Err(e) => {
                                warn!("Failed to generate open token: {:?}", e);
                                continue;
                            }
                        };
                        let open_url =
                            format!("{}/slack/request/open?token={}", public_url, open_token);

                        send_nudge(
                            &bot_token,
                            channel,
                            ts,
                            &format!(
                                "👋 Reminder: Your secret is ready. Click here to view: {}",
                                open_url
                            ),
                            &slack_config.api_base_url,
                        )
                        .await
                    } else {
                        debug!(
                            "Flow {} missing recipient DM info, skipping nudge",
                            flow.request_id
                        );
                        continue;
                    }
                }
                _ => {
                    debug!(
                        "Flow {} in state {:?}, no nudge needed",
                        flow.request_id, flow.state
                    );
                    continue;
                }
            };

            match result {
                Ok(()) => {
                    debug!("Sent nudge for flow {}", flow.request_id);
                    sent += 1;
                }
                Err(e) => {
                    warn!("Failed to send nudge for flow {}: {:?}", flow.request_id, e);
                }
            }
        }
    }

    Ok(sent)
}
