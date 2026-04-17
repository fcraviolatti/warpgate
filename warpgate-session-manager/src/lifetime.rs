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
