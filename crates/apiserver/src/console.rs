//! An instance's console output: the end of its serial console log, read from its node.
//!
//! What the guest wrote, as it wrote it: bytes that a terminal may take as control sequences.
//! Served as `application/octet-stream`, never as a page.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use axum::extract::rejection::QueryRejection;
use axum::extract::{Path, Query, State};
use axum::http::header;
use axum::response::IntoResponse;
use serde::Deserialize;
use torngat_api::Name;
use uuid::Uuid;

use crate::handlers::load_instance;
use crate::{ApiError, AppState};

/// What is sent when the request does not say.
pub const DEFAULT_BYTES: u32 = 64 << 10;
/// The most that is sent: what a node keeps of a console log (`torngat_agent::console::KEEP`).
pub const MAX_BYTES: u32 = 1 << 20;

#[derive(Debug, thiserror::Error)]
pub enum ConsoleError {
    /// Not now (the node is not connected, busy or slow): may work on a retry.
    #[error("the instance's node cannot be reached")]
    Unreachable,
    #[error("{0}")]
    Failed(String),
}

type ReadFuture = Pin<Box<dyn Future<Output = Result<Vec<u8>, ConsoleError>> + Send>>;
type Read = dyn Fn(Name, Uuid, u32) -> ReadFuture + Send + Sync;

/// Reads the end of an instance's console log from its node: `(node, instance uid, max bytes)`.
#[derive(Clone)]
pub struct Consoles(Arc<Read>);

impl std::fmt::Debug for Consoles {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Consoles")
    }
}

impl Consoles {
    pub fn new<F>(read: impl Fn(Name, Uuid, u32) -> F + Send + Sync + 'static) -> Self
    where
        F: Future<Output = Result<Vec<u8>, ConsoleError>> + Send + 'static,
    {
        Self(Arc::new(move |n, u, b| Box::pin(read(n, u, b))))
    }
}

#[derive(Debug, Deserialize)]
pub struct OutputQuery {
    bytes: Option<u32>,
}

pub async fn get_console_output(
    State(st): State<AppState>,
    Path((org, project, instance)): Path<(String, String, String)>,
    q: Result<Query<OutputQuery>, QueryRejection>,
) -> Result<impl IntoResponse, ApiError> {
    let Query(q) = q.map_err(|e| ApiError::InvalidArgument(e.body_text()))?;
    let bytes = q.bytes.unwrap_or(DEFAULT_BYTES);
    if !(1..=MAX_BYTES).contains(&bytes) {
        return Err(ApiError::InvalidArgument(format!(
            "bytes must be from 1 to {MAX_BYTES}"
        )));
    }
    let inst = load_instance(&st, &org, &project, &instance).await?;
    let node = inst.status.node.ok_or_else(|| {
        ApiError::FailedPrecondition("the instance is not on a node yet: no console".into())
    })?;
    let out = (st.consoles.0)(node, inst.metadata.uid, bytes)
        .await
        .map_err(|e| match e {
            ConsoleError::Unreachable => ApiError::Unavailable,
            ConsoleError::Failed(e) => ApiError::Internal(e),
        })?;
    let headers = [
        (header::CONTENT_TYPE, "application/octet-stream"),
        (header::CACHE_CONTROL, "no-store"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
    ];
    Ok((headers, out))
}
