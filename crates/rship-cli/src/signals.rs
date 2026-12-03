//! Process-lifetime `SIGINT` / `SIGTERM` handling for the CLI.
//!
//! [`install`] registers ONE listener at startup that lives until the process exits, so no
//! signal is lost between command phases and a blocked command can never swallow one:
//!
//! - The first signal is recorded (exit `130` for `SIGINT`, `143` for `SIGTERM`), cancels
//!   the process-wide [`cancel_flag`], and wakes every [`SignalSubscription`].
//! - Commands that handle cancellation cooperatively call [`ack_cancellation`] when they
//!   start their cleanup (journal flush, `StateActor` shutdown, refresh drain).
//! - If nothing is subscribed (a plain prompt, say), the process exits at once with the
//!   signal's code. If a subscriber exists but nobody acknowledges within
//!   [`SIGNAL_ACK_GRACE`] (a command blocked in a stdout `write(2)` or a cooked-mode stdin
//!   read), the process exits with that code.
//! - A second signal exits immediately.

use rship_core::engine::CancelFlag;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::time::Duration;
use tokio::sync::watch;

/// How long a subscribed command has to acknowledge the first signal before the process
/// exits anyway.
pub const SIGNAL_ACK_GRACE: Duration = Duration::from_secs(2);

/// OS termination signal caught by the CLI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InterruptSignal {
    SigInt,
    #[cfg(unix)]
    SigTerm,
}

impl InterruptSignal {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SigInt => "SIGINT",
            #[cfg(unix)]
            Self::SigTerm => "SIGTERM",
        }
    }

    pub fn exit_code(self) -> u8 {
        match self {
            Self::SigInt => crate::errors::EXIT_CANCELLED,
            #[cfg(unix)]
            Self::SigTerm => crate::errors::EXIT_SIGTERM,
        }
    }
}

struct SignalState {
    cancel: CancelFlag,
    /// Exit code of the first signal (`0` = none yet).
    first_exit_code: AtomicU8,
    acknowledged: AtomicBool,
    tx: watch::Sender<Option<InterruptSignal>>,
}

fn state() -> &'static SignalState {
    static STATE: OnceLock<SignalState> = OnceLock::new();
    STATE.get_or_init(|| SignalState {
        cancel: CancelFlag::new(),
        first_exit_code: AtomicU8::new(0),
        acknowledged: AtomicBool::new(false),
        tx: watch::channel(None).0,
    })
}

/// Install the process-lifetime signal listener. Call once from inside the Tokio runtime,
/// before any command code runs.
pub fn install() {
    let _ = state();
    #[cfg(unix)]
    {
        use tokio::signal::unix::{Signal, SignalKind, signal};

        async fn recv(sig: &mut Option<Signal>) {
            if let Some(s) = sig.as_mut()
                && s.recv().await.is_some()
            {
                return;
            }
            std::future::pending::<()>().await
        }

        // A failed registration leaves that signal's default disposition in place.
        let mut sigint = signal(SignalKind::interrupt()).ok();
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::spawn(async move {
            loop {
                let sig = tokio::select! {
                    () = recv(&mut sigint) => InterruptSignal::SigInt,
                    () = recv(&mut sigterm) => InterruptSignal::SigTerm,
                };
                on_signal(sig);
            }
        });
    }
    #[cfg(not(unix))]
    {
        tokio::spawn(async move {
            while tokio::signal::ctrl_c().await.is_ok() {
                on_signal(InterruptSignal::SigInt);
            }
        });
    }
}

fn on_signal(sig: InterruptSignal) {
    let st = state();
    if st
        .first_exit_code
        .compare_exchange(0, sig.exit_code(), Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        // Second signal: stop now.
        hard_exit(sig.exit_code());
    }
    st.cancel.cancel();
    st.tx.send_replace(Some(sig));
    if st.acknowledged.load(Ordering::SeqCst) {
        return;
    }
    // Subscribers acknowledge before they drop their subscription, so re-checking the
    // acknowledgement after an empty receiver count cannot miss a cooperative handler.
    if st.tx.receiver_count() == 0 && !st.acknowledged.load(Ordering::SeqCst) {
        hard_exit(sig.exit_code());
    }
    tokio::spawn(async move {
        tokio::time::sleep(SIGNAL_ACK_GRACE).await;
        if !state().acknowledged.load(Ordering::SeqCst) {
            hard_exit(sig.exit_code());
        }
    });
}

fn hard_exit(code: u8) -> ! {
    crate::tui::restore_cursor_if_hidden();
    std::process::exit(i32::from(code))
}

/// Mark that the running command is handling the signal cooperatively, so the listener
/// does not force an exit after [`SIGNAL_ACK_GRACE`]. A second signal still exits at once.
pub fn ack_cancellation() {
    state().acknowledged.store(true, Ordering::SeqCst);
}

/// Process-wide cancellation flag, cancelled by the first signal.
pub fn cancel_flag() -> CancelFlag {
    state().cancel.clone()
}

/// Exit code (`130` / `143`) of the first signal received, if any.
pub fn recorded_exit_code() -> Option<u8> {
    match state().first_exit_code.load(Ordering::SeqCst) {
        0 => None,
        code => Some(code),
    }
}

/// Subscribe to the first signal. Subscribing marks the process as having a cooperative
/// handler, so the first signal gets [`SIGNAL_ACK_GRACE`] instead of an immediate exit.
pub fn subscribe() -> SignalSubscription {
    SignalSubscription {
        rx: state().tx.subscribe(),
    }
}

/// Live subscription to the first `SIGINT` / `SIGTERM` (see [`subscribe`]).
pub struct SignalSubscription {
    rx: watch::Receiver<Option<InterruptSignal>>,
}

impl SignalSubscription {
    /// Resolve with the first signal, immediately if one has already arrived.
    pub async fn interrupted(&mut self) -> InterruptSignal {
        loop {
            if let Some(sig) = *self.rx.borrow_and_update() {
                return sig;
            }
            if self.rx.changed().await.is_err() {
                // The sender lives in a static and is never dropped.
                std::future::pending::<()>().await;
            }
        }
    }
}
