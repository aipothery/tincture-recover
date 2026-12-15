use serde::{Deserialize, Serialize};

/// Real-time activity event published on the StorageEngine broadcast bus and `/api/v1/events` SSE stream.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActivityEvent {
    pub event_id: String,
    pub timestamp_ms: i64,
    pub kind: String,
    pub space_slug: Option<String>,
    pub summary: String,
}
