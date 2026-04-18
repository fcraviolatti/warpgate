use std::time::{Duration, Instant, SystemTime};

use serde::Serialize;
use tokio::sync::{broadcast, mpsc, oneshot};
use uuid::Uuid;

use crate::events::UiEvent;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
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

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime};

    use tokio::sync::{broadcast, mpsc, oneshot};
    use uuid::Uuid;

    use super::*;
    use crate::events::UiEvent;

    fn make_session(cert_expiry: SystemTime, warn_before: Duration) -> (
        ManagedSession,
        mpsc::Receiver<Vec<u8>>,
        broadcast::Receiver<UiEvent>,
        oneshot::Receiver<()>,
    ) {
        let (stderr_tx, stderr_rx) = mpsc::channel(32);
        let (ui_tx, ui_rx) = broadcast::channel(32);
        let (shutdown_tx, shutdown_rx) = oneshot::channel();

        let session = ManagedSession::new(
            Uuid::new_v4(),
            "testuser".into(),
            "target-01".into(),
            "serial-xyz".into(),
            cert_expiry,
            warn_before,
            stderr_tx,
            ui_tx,
            shutdown_tx,
        );
        (session, stderr_rx, ui_rx, shutdown_rx)
    }

    // --- remaining() ---

    #[test]
    fn remaining_future_expiry() {
        let expiry = SystemTime::now() + Duration::from_secs(600);
        let (session, _, _, _) = make_session(expiry, Duration::from_secs(60));
        let rem = session.remaining();
        assert!(rem > Duration::from_secs(590), "expected ~600s remaining, got {rem:?}");
    }

    #[test]
    fn remaining_past_expiry_is_zero() {
        let expiry = SystemTime::now() - Duration::from_secs(10);
        let (session, _, _, _) = make_session(expiry, Duration::from_secs(60));
        assert_eq!(session.remaining(), Duration::ZERO);
    }

    // --- tick() warning threshold ---

    #[tokio::test]
    async fn tick_sends_warning_when_below_threshold() {
        // Cert expires in 30s, warn_before is 60s → warning should fire
        let expiry = SystemTime::now() + Duration::from_secs(30);
        let (mut session, mut stderr_rx, mut ui_rx, _) = make_session(expiry, Duration::from_secs(60));

        session.tick().await;

        assert!(session.warn_sent, "warn_sent should be true after tick");

        // UI event should be SessionWarning
        let event = ui_rx.try_recv().expect("should have 2 events (tick + warning)");
        assert!(matches!(event, UiEvent::SessionTick { .. }));
        let event = ui_rx.try_recv().expect("warning event");
        assert!(matches!(event, UiEvent::SessionWarning { .. }));

        // SSH stderr should have a message
        let msg = stderr_rx.try_recv().expect("warning message on stderr");
        assert!(!msg.is_empty());
    }

    #[tokio::test]
    async fn tick_no_warning_above_threshold() {
        // Cert expires in 300s, warn_before is 60s → no warning yet
        let expiry = SystemTime::now() + Duration::from_secs(300);
        let (mut session, mut stderr_rx, mut ui_rx, _) = make_session(expiry, Duration::from_secs(60));

        session.tick().await;

        assert!(!session.warn_sent);
        // Only SessionTick, no SessionWarning
        let event = ui_rx.try_recv().expect("tick event");
        assert!(matches!(event, UiEvent::SessionTick { .. }));
        assert!(ui_rx.try_recv().is_err(), "no second event expected");
        assert!(stderr_rx.try_recv().is_err(), "no stderr message expected");
    }

    #[tokio::test]
    async fn tick_warning_sent_only_once() {
        let expiry = SystemTime::now() + Duration::from_secs(10);
        let (mut session, _, mut ui_rx, _) = make_session(expiry, Duration::from_secs(60));

        session.tick().await;
        // drain events
        while ui_rx.try_recv().is_ok() {}

        session.tick().await;
        // Second tick: still below threshold but warn_sent=true → no new warning
        let events: Vec<_> = std::iter::from_fn(|| ui_rx.try_recv().ok()).collect();
        assert!(
            events.iter().all(|e| !matches!(e, UiEvent::SessionWarning { .. })),
            "warning should not be sent twice"
        );
    }

    // --- terminate() ---

    #[tokio::test]
    async fn terminate_sends_terminated_event_and_closes_shutdown() {
        let expiry = SystemTime::now() + Duration::from_secs(600);
        let (mut session, mut stderr_rx, mut ui_rx, shutdown_rx) =
            make_session(expiry, Duration::from_secs(60));

        session.terminate(TerminationReason::CertExpired).await;

        // UI event
        let _ = ui_rx.try_recv(); // may have SessionTick if tick was called first
        let event = ui_rx
            .try_recv()
            .or_else(|_| ui_rx.try_recv())
            .expect("terminated event");
        assert!(matches!(event, UiEvent::SessionTerminated { reason: TerminationReason::CertExpired, .. }));

        // Shutdown channel should be closed (sender consumed)
        assert!(shutdown_rx.try_recv().is_ok() || session.shutdown_tx.is_none());

        // stderr message
        let msg = stderr_rx.try_recv().expect("termination message");
        let text = String::from_utf8_lossy(&msg);
        assert!(text.contains("expired") || text.contains("terminat"));
    }

    #[tokio::test]
    async fn terminate_admin_forced_message() {
        let expiry = SystemTime::now() + Duration::from_secs(600);
        let (mut session, mut stderr_rx, _, _) = make_session(expiry, Duration::from_secs(60));

        session.terminate(TerminationReason::AdminForced).await;

        let msg = stderr_rx.try_recv().expect("admin termination message");
        let text = String::from_utf8_lossy(&msg);
        assert!(text.contains("administrator") || text.contains("admin"));
    }

    // --- already-expired at creation ---

    #[tokio::test]
    async fn tick_expired_at_creation_terminates_immediately() {
        let expiry = SystemTime::now() - Duration::from_secs(1);
        let (mut session, _, mut ui_rx, _) = make_session(expiry, Duration::from_secs(60));

        session.tick().await;

        let events: Vec<_> = std::iter::from_fn(|| ui_rx.try_recv().ok()).collect();
        assert!(
            events.iter().any(|e| matches!(e, UiEvent::SessionTerminated { .. })),
            "expired session should be terminated on first tick"
        );
    }
}
