use std::time::{Duration, Instant, SystemTime};

use serde::Serialize;
use tokio::sync::{broadcast, mpsc, oneshot};
use uuid::Uuid;

use crate::events::UiEvent;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TerminationReason {
    CertExpired,
    AdminForced,
}

pub struct ManagedSession {
    pub id: Uuid,
    pub user: String,
    pub target: String,
    pub cert_serial: String,

    pub connected_at: Instant,
    pub cert_expiry: SystemTime,
    pub warn_before: Duration,
    pub warn_sent: bool,

    pub ssh_stderr_tx: mpsc::Sender<Vec<u8>>,
    pub ui_event_tx: broadcast::Sender<UiEvent>,
    pub shutdown_tx: Option<oneshot::Sender<()>>,
}

impl ManagedSession {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: Uuid,
        user: String,
        target: String,
        cert_serial: String,
        cert_expiry: SystemTime,
        warn_before: Duration,
        ssh_stderr_tx: mpsc::Sender<Vec<u8>>,
        ui_event_tx: broadcast::Sender<UiEvent>,
        shutdown_tx: oneshot::Sender<()>,
    ) -> Self {
        Self {
            id,
            user,
            target,
            cert_serial,
            connected_at: Instant::now(),
            cert_expiry,
            warn_before,
            warn_sent: false,
            ssh_stderr_tx,
            ui_event_tx,
            shutdown_tx: Some(shutdown_tx),
        }
    }

    pub fn remaining(&self) -> Duration {
        self.cert_expiry
            .duration_since(SystemTime::now())
            .unwrap_or(Duration::ZERO)
    }

    pub async fn tick(&mut self) {
        let remaining = self.remaining();

        let _ = self.ui_event_tx.send(UiEvent::SessionTick {
            session_id: self.id,
            remaining_secs: remaining.as_secs(),
        });

        if remaining <= self.warn_before && !self.warn_sent {
            self.send_ssh_warning(remaining).await;
            let _ = self.ui_event_tx.send(UiEvent::SessionWarning {
                session_id: self.id,
                remaining_secs: remaining.as_secs(),
            });
            self.warn_sent = true;
        }

        if remaining.is_zero() {
            self.terminate(TerminationReason::CertExpired).await;
        }
    }

    async fn send_ssh_warning(&self, remaining: Duration) {
        let mins = remaining.as_secs() / 60;
        let secs = remaining.as_secs() % 60;
        let msg = format!(
            "\r\n\x1b[33m[warpgate] Session expiring in {}m {}s. Save your work.\x1b[0m\r\n",
            mins, secs
        );
        let _ = self.ssh_stderr_tx.send(msg.into_bytes()).await;
    }

    pub async fn terminate(&mut self, reason: TerminationReason) {
        let msg = match reason {
            TerminationReason::CertExpired => {
                "\r\n\x1b[31m[warpgate] Session terminated: SSH certificate expired.\x1b[0m\r\n"
            }
            TerminationReason::AdminForced => {
                "\r\n\x1b[31m[warpgate] Session terminated by administrator.\x1b[0m\r\n"
            }
        };
        let _ = self.ssh_stderr_tx.send(msg.as_bytes().to_vec()).await;

        let _ = self.ui_event_tx.send(UiEvent::SessionTerminated {
            session_id: self.id,
            reason: reason.clone(),
        });

        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }

        tracing::info!(
            session_id = %self.id,
            user = %self.user,
            target = %self.target,
            cert_serial = %self.cert_serial,
            reason = ?reason,
            "Session terminated"
        );
    }
}
