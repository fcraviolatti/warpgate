use futures::{SinkExt, StreamExt};
use poem::handler;
use poem::web::websocket::{Message, WebSocket, WebSocketStream};
use poem::web::Data;
use poem::IntoResponse;
use uuid::Uuid;
use warpgate_common::{AdminPermission, WarpgateError};
use warpgate_common_http::AuthenticatedRequestContext;

use super::common::require_admin_permission;

/// WebSocket endpoint: streams Vault session lifecycle events for a specific session.
/// The frontend SessionCountdown.svelte connects here to receive session_tick,
/// session_warning, and session_terminated events.
#[handler]
pub async fn api_get_vault_session_events(
    ctx: Data<&AuthenticatedRequestContext>,
    ws: WebSocket,
    id: poem::web::Path<Uuid>,
) -> Result<impl IntoResponse, WarpgateError> {
    require_admin_permission(&ctx, Some(AdminPermission::SessionsView)).await?;

    let receiver = ctx.services().vault_events.subscribe(&id).await;

    Ok(ws
        .on_upgrade(|socket| async move {
            let (mut sink, _): (futures::stream::SplitSink<WebSocketStream, Message>, _) =
                socket.split();

            let Some(mut receiver) = receiver else {
                // No Vault session manager active for this session — close immediately
                let _ = sink
                    .send(Message::Text(r#"{"type":"not_available"}"#.into()))
                    .await;
                return Ok::<(), anyhow::Error>(());
            };

            loop {
                match receiver.recv().await {
                    Ok(event) => {
                        let json = serde_json::to_string(&event)
                            .unwrap_or_else(|_| r#"{"type":"error"}"#.into());
                        if sink.send(Message::Text(json)).await.is_err() {
                            break;
                        }
                        // Stop streaming after session_terminated
                        if matches!(
                            event,
                            warpgate_session_manager::UiEvent::SessionTerminated { .. }
                        ) {
                            break;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                }
            }

            Ok::<(), anyhow::Error>(())
        })
        .into_response())
}
