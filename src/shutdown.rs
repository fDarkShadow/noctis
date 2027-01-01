//! Stop signals of `noctis serve`.

use std::future::Future;
use std::io;

/// Resolves on Ctrl+C (SIGINT) or `docker stop` (SIGTERM).
///
/// A handler is required: as PID 1 of a container, noctis gets no default signal
/// action from the kernel, so both signals would be ignored until SIGKILL.
/// The handlers are installed by this call, not when the future is first polled.
#[cfg(unix)]
pub fn signal() -> io::Result<impl Future<Output = ()>> {
    use tokio::signal::unix::{signal, SignalKind};

    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    Ok(async move {
        tokio::select! {
            _ = interrupt.recv() => {}
            _ = terminate.recv() => {}
        }
    })
}

#[cfg(not(unix))]
pub fn signal() -> io::Result<impl Future<Output = ()>> {
    Ok(async {
        let _ = tokio::signal::ctrl_c().await;
    })
}

#[cfg(all(test, unix))]
mod tests {
    use std::time::Duration;

    #[tokio::test]
    async fn resolves_on_sigint_and_sigterm() {
        for sig in [libc::SIGINT, libc::SIGTERM] {
            let stop = super::signal().unwrap();
            // SAFETY: a handler for `sig` is installed by the call above.
            assert_eq!(unsafe { libc::raise(sig) }, 0);
            tokio::time::timeout(Duration::from_secs(5), stop)
                .await
                .expect("signal not seen");
        }
    }
}
