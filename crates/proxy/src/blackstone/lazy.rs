//! The first-use fetch of a dynamic node (Go `lazyInit`, `leaveInitFlight`, `runInitFlight` and
//! `Close` in adapter/outbound/xhttp.go).
//!
//! The control API is called only when a real connection needs the node, never at build. All
//! callers arriving while a fetch runs share it; it runs on its own task under one 15s budget so
//! one caller's cancellation cannot poison another. When every waiting caller has gone, the
//! fetch is cancelled and the next caller starts a fresh one. A published generation is reused
//! for an hour; after that the next caller waits for a new fetch. A failed or cancelled fetch
//! publishes nothing, so a failed refresh keeps the previous generation. Replaced generations are
//! retained until `close`, because streams opened on them still own their delegate.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use concord_common::Tasks;
use concord_common::sync::lock;
use tokio::sync::watch;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use super::api;

/// Go `time.Since(h.lastFetch) < time.Hour`.
pub(crate) const REFRESH: Duration = Duration::from_secs(3600);
/// Go `xhttpInitTimeout`, over the fetch, the selection and the publication.
pub(crate) const INIT_BUDGET: Duration = Duration::from_secs(15);

pub(crate) type InitFuture<T> = Pin<Box<dyn Future<Output = io::Result<T>> + Send>>;
type Init<T> = Arc<dyn Fn() -> InitFuture<T> + Send + Sync>;
/// `None` until the flight ends. The error is kept as kind and text: `io::Error` is not `Clone`.
type Outcome = Option<Result<(), (io::ErrorKind, String)>>;

struct Flight {
    id: u64,
    waiters: usize,
    stop: CancellationToken,
    done: watch::Receiver<Outcome>,
}

struct State<T> {
    closed: bool,
    current: Option<Arc<T>>,
    /// Go `isInit` with `lastFetch`.
    fetched: Option<Instant>,
    retired: Vec<Arc<T>>,
    flight: Option<Flight>,
    next: u64,
}

pub(crate) struct Lazy<T> {
    state: Arc<Mutex<State<T>>>,
    init: Init<T>,
    tasks: Tasks,
}

/// Go `blackstoneStageError(stage, ctx.Err())`.
fn stage(kind: io::ErrorKind, cause: &str) -> io::Error {
    api::failure(kind, "node-selection", "none", cause, 0, "unknown")
}

fn cancelled() -> io::Error {
    stage(io::ErrorKind::Interrupted, "cancellation")
}

/// Go `net.ErrClosed`.
fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, "blackstone: node closed")
}

/// Go `blackstoneReportFailure`: one redacted control failure a minute, process-wide.
fn report(err: &io::Error) {
    static GATE: Mutex<Option<std::time::Instant>> = Mutex::new(None);
    let text = err.to_string();
    if !text.starts_with("blackstone control ") {
        return;
    }
    let now = std::time::Instant::now();
    {
        let mut last = lock(&GATE);
        if last.is_some_and(|at| now.duration_since(at) < Duration::from_secs(60)) {
            return;
        }
        *last = Some(now);
    }
    tracing::warn!("{text}");
}

/// One caller's membership in a flight (Go `xhttpInitWaiter`). Dropping it is the caller
/// leaving: the last one out cancels and detaches the flight.
struct Waiter<T> {
    state: Arc<Mutex<State<T>>>,
    id: u64,
}

impl<T> Drop for Waiter<T> {
    fn drop(&mut self) {
        let mut state = lock(&self.state);
        let abandoned = match state.flight.as_mut() {
            Some(flight) if flight.id == self.id => {
                flight.waiters = flight.waiters.saturating_sub(1);
                flight.waiters == 0
            }
            _ => false,
        };
        if abandoned && let Some(flight) = state.flight.take() {
            flight.stop.cancel();
        }
    }
}

impl<T: Send + Sync + 'static> Lazy<T> {
    pub(crate) fn new<F>(tasks: Tasks, init: F) -> Self
    where
        F: Fn() -> InitFuture<T> + Send + Sync + 'static,
    {
        let state = State { closed: false, current: None, fetched: None, retired: Vec::new(), flight: None, next: 0 };
        Lazy { state: Arc::new(Mutex::new(state)), init: Arc::new(init), tasks }
    }

    /// Go `lazyInit`: returns once a generation younger than an hour is published, joining or
    /// starting the fetch otherwise.
    pub(crate) async fn ensure(&self) -> io::Result<()> {
        let (mut done, waiter) = {
            let mut guard = lock(&self.state);
            let state = &mut *guard;
            if state.closed {
                return Err(closed());
            }
            if state.fetched.is_some_and(|at| at.elapsed() < REFRESH) {
                return Ok(());
            }
            if state.flight.as_ref().is_some_and(|flight| flight.waiters == 0)
                && let Some(flight) = state.flight.take()
            {
                flight.stop.cancel();
            }
            let next = &mut state.next;
            let flight = state.flight.get_or_insert_with(|| {
                let id = *next;
                *next = next.wrapping_add(1);
                let stop = CancellationToken::new();
                let (tx, rx) = watch::channel(None);
                drop(self.tasks.spawn(run(self.state.clone(), self.init.clone(), id, stop.clone(), tx)));
                Flight { id, waiters: 0, stop, done: rx }
            });
            flight.waiters += 1;
            (flight.done.clone(), Waiter { state: self.state.clone(), id: flight.id })
        };
        let outcome = match done.wait_for(Option::is_some).await {
            Ok(outcome) => outcome.clone(),
            // The task was stopped with the engine before it ended.
            Err(_) => None,
        };
        drop(waiter);
        match outcome {
            Some(Ok(())) => Ok(()),
            Some(Err((kind, text))) => Err(io::Error::new(kind, text)),
            None => Err(cancelled()),
        }
    }

    /// Go `transportSnapshot`: the published generation.
    pub(crate) fn snapshot(&self) -> io::Result<Arc<T>> {
        let state = lock(&self.state);
        if state.closed {
            return Err(closed());
        }
        state.current.clone().ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "blackstone: node not initialized"))
    }

    /// The published generation without fetching (Go `SupportUDP` reads `isInit`).
    pub(crate) fn published(&self) -> Option<Arc<T>> {
        let state = lock(&self.state);
        if state.closed || state.fetched.is_none() {
            return None;
        }
        state.current.clone()
    }

    /// Go `Close`: cancels a running fetch and hands back every generation, retired ones first,
    /// for the caller to close. A second close returns nothing.
    pub(crate) fn close(&self) -> Vec<Arc<T>> {
        let mut state = lock(&self.state);
        if state.closed {
            return Vec::new();
        }
        state.closed = true;
        state.fetched = None;
        if let Some(flight) = state.flight.take() {
            flight.stop.cancel();
        }
        let mut all = std::mem::take(&mut state.retired);
        all.extend(state.current.take());
        all
    }
}

/// Go `runInitFlight`.
async fn run<T>(state: Arc<Mutex<State<T>>>, init: Init<T>, id: u64, stop: CancellationToken, done: watch::Sender<Outcome>) {
    let started = Instant::now();
    let live = |state: &State<T>| state.flight.as_ref().is_some_and(|flight| flight.id == id && flight.waiters > 0);
    if !live(&lock(&state)) {
        stop.cancel();
    }
    let result = tokio::select! {
        biased;
        () = stop.cancelled() => Err(cancelled()),
        reply = tokio::time::timeout(INIT_BUDGET, init()) => {
            reply.unwrap_or_else(|_| Err(stage(io::ErrorKind::TimedOut, "deadline")))
        }
    };
    let mut discarded = None;
    let outcome = {
        let mut guard = lock(&state);
        let result = match result {
            Ok(value) if started.elapsed() >= INIT_BUDGET => {
                discarded = Some(value);
                Err(stage(io::ErrorKind::TimedOut, "deadline"))
            }
            Ok(value) if stop.is_cancelled() || !live(&guard) => {
                discarded = Some(value);
                Err(cancelled())
            }
            other => other,
        };
        let current = guard.flight.as_ref().is_some_and(|flight| flight.id == id);
        let outcome = match result {
            Ok(value) => {
                let state = &mut *guard;
                if let Some(old) = state.current.replace(Arc::new(value)) {
                    state.retired.push(old);
                }
                state.fetched = Some(Instant::now());
                Ok(())
            }
            Err(err) => Err(err),
        };
        if current {
            guard.flight = None;
        }
        outcome
    };
    // Outside the lock, like Go closing the discarded delegate after unlocking.
    drop(discarded);
    let outcome = match outcome {
        Ok(()) => Ok(()),
        Err(err) => {
            report(&err);
            Err((err.kind(), err.to_string()))
        }
    };
    stop.cancel();
    done.send_replace(Some(outcome));
}

#[cfg(test)]
#[path = "lazy_tests.rs"]
mod tests;
