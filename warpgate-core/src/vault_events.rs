use std::collections::HashMap;
use std::sync::Arc;

use tokio::sync::{broadcast, Mutex};
use uuid::Uuid;
use warpgate_session_manager::UiEvent;

/// Global registry of per-session Vault UI event senders.
/// When Vault SSH CA is enabled for a session, the session manager
/// registers its broadcast sender here so WebSocket clients can subscribe.
#[derive(Clone, Default)]
pub struct VaultEventRegistry {
    senders: Arc<Mutex<HashMap<Uuid, broadcast::Sender<UiEvent>>>>,
}

impl VaultEventRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn register(&self, session_id: Uuid, sender: broadcast::Sender<UiEvent>) {
        self.senders.lock().await.insert(session_id, sender);
    }

    pub async fn deregister(&self, session_id: &Uuid) {
        self.senders.lock().await.remove(session_id);
    }

    pub async fn subscribe(&self, session_id: &Uuid) -> Option<broadcast::Receiver<UiEvent>> {
        self.senders
            .lock()
            .await
            .get(session_id)
            .map(broadcast::Sender::subscribe)
    }
}
