//! One process-wide reactor. Blocking DNS, interface binding and initial
//! handshakes run outside these workers, never on a socket readiness task.
use crate::{AtrError, AtrResult};
use std::sync::LazyLock;
use tokio::runtime::{Builder, Handle, Runtime};

static IO: LazyLock<AtrResult<Runtime>> = LazyLock::new(|| {
    Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(32)
        .thread_name("libreatrust-io")
        .enable_all()
        .build()
        .map_err(|e| AtrError::Internal(format!("start I/O runtime: {e}")))
});

/// Shared executor for the native tunnel and its platform adapters.
pub fn io_runtime() -> AtrResult<&'static Handle> {
    IO.as_ref().map(Runtime::handle).map_err(Clone::clone)
}
