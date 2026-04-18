use std::time::Duration;

use warpgate_common::SessionLifetimeConfig;

use crate::managed_session::ManagedSession;

pub async fn run_session_monitor(mut session: ManagedSession, config: &SessionLifetimeConfig) {
    let interval = Duration::from_secs(config.check_interval_secs);
    let mut ticker = tokio::time::interval(interval);

    loop {
        ticker.tick().await;
        session.tick().await;

        if session.remaining().is_zero() {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime};

    use tokio::sync::{broadcast, mpsc, oneshot};
    use uuid::Uuid;
    use warpgate_common::SessionLifetimeConfig;

    use super::*;
    use crate::events::UiEvent;
    use crate::managed_session::ManagedSession;

    #[tokio::test]
    async fn monitor_exits_when_cert_already_expired() {
        let expiry = SystemTime::now() - Duration::from_secs(1);
        let (stderr_tx, _) = mpsc::channel(32);
        let (ui_tx, mut ui_rx) = broadcast::channel(32);
        let (shutdown_tx, _) = oneshot::channel();

        let session = ManagedSession::new(
            Uuid::new_v4(),
            "user".into(),
            "target".into(),
            "serial".into(),
            expiry,
            Duration::from_secs(60),
            stderr_tx,
            ui_tx,
            shutdown_tx,
        );

        let cfg = SessionLifetimeConfig {
            enabled: true,
            warn_before_secs: 60,
            check_interval_secs: 1,
        };

        // Should complete almost immediately since cert is already expired
        tokio::time::timeout(Duration::from_secs(5), run_session_monitor(session, &cfg))
            .await
            .expect("monitor should exit promptly for already-expired cert");

        let events: Vec<_> = std::iter::from_fn(|| ui_rx.try_recv().ok()).collect();
        assert!(
            events.iter().any(|e| matches!(e, UiEvent::SessionTerminated { .. })),
            "expected SessionTerminated event"
        );
    }
}
