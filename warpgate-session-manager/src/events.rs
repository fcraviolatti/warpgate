use serde::Serialize;
use uuid::Uuid;

use crate::managed_session::TerminationReason;

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum UiEvent {
    SessionTick {
        session_id: Uuid,
        remaining_secs: u64,
    },
    SessionWarning {
        session_id: Uuid,
        remaining_secs: u64,
    },
    SessionTerminated {
        session_id: Uuid,
        reason: TerminationReason,
    },
}
