use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use tokio::sync::Notify;
use tokio_util::task::TaskTracker;

use super::*;

#[derive(Clone)]
enum Step {
    Value(u32),
    Fail,
    Hang,
    /// Waits for the notify, then yields the value.
    Gate(Arc<Notify>, u32),
}

/// Sets the flag when the init future is dropped before it finished.
struct Dropped(Arc<AtomicBool>, bool);

impl Drop for Dropped {
    fn drop(&mut self) {
        if !self.1 {
            self.0.store(true, Ordering::SeqCst);
        }
    }
}

#[derive(Default)]
struct Script {
    calls: AtomicUsize,
    steps: Mutex<Vec<Step>>,
    abandoned: Arc<AtomicBool>,
}

/// A generation: closing the node must hand every one of these back.
#[derive(Debug, PartialEq)]
struct Gen(u32);

fn tasks() -> Tasks {
    Tasks::current(TaskTracker::new(), CancellationToken::new())
}

fn node(script: &Arc<Script>) -> Lazy<Gen> {
    let script = script.clone();
    Lazy::new(tasks(), move || {
        let call = script.calls.fetch_add(1, Ordering::SeqCst);
        let step = lock(&script.steps).get(call).cloned().unwrap_or(Step::Fail);
        let flag = script.abandoned.clone();
        Box::pin(async move {
            let mut guard = Dropped(flag, false);
            let out = match step {
                Step::Value(v) => Ok(Gen(v)),
                Step::Fail => Err(api::failure(io::ErrorKind::InvalidData, "decrypt", "none", "unclassified", 0, "unknown")),
                Step::Hang => std::future::pending().await,
                Step::Gate(gate, v) => {
                    gate.notified().await;
                    Ok(Gen(v))
                }
            };
            guard.1 = true;
            out
        })
    })
}

fn script(steps: Vec<Step>) -> Arc<Script> {
    Arc::new(Script { steps: Mutex::new(steps), ..Script::default() })
}

async fn settle() {
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
}

#[tokio::test(start_paused = true)]
async fn concurrent_callers_share_one_fetch() {
    let gate = Arc::new(Notify::new());
    let s = script(vec![Step::Gate(gate.clone(), 7)]);
    let lazy = Arc::new(node(&s));
    let mut callers = Vec::new();
    for _ in 0..5 {
        let lazy = lazy.clone();
        callers.push(tokio::spawn(async move { lazy.ensure().await }));
    }
    settle().await;
    assert!(lazy.published().is_none(), "nothing is published before the fetch ends");
    gate.notify_one();
    for caller in callers {
        caller.await.unwrap().unwrap();
    }
    assert_eq!(s.calls.load(Ordering::SeqCst), 1);
    assert_eq!(*lazy.snapshot().unwrap(), Gen(7));
    assert_eq!(*lazy.published().unwrap(), Gen(7));
}

#[tokio::test(start_paused = true)]
async fn generation_is_reused_for_an_hour_then_refreshed_and_retired() {
    let s = script(vec![Step::Value(1), Step::Value(2)]);
    let lazy = node(&s);
    lazy.ensure().await.unwrap();
    tokio::time::advance(REFRESH - Duration::from_secs(1)).await;
    lazy.ensure().await.unwrap();
    assert_eq!(s.calls.load(Ordering::SeqCst), 1, "younger than an hour: no new fetch");
    let old = lazy.snapshot().unwrap();
    tokio::time::advance(Duration::from_secs(2)).await;
    lazy.ensure().await.unwrap();
    assert_eq!(s.calls.load(Ordering::SeqCst), 2);
    assert_eq!(*lazy.snapshot().unwrap(), Gen(2));
    assert_eq!(*old, Gen(1), "an old-generation holder keeps its delegate");
    let all = lazy.close();
    assert_eq!(all.iter().map(|g| g.0).collect::<Vec<_>>(), vec![1, 2], "retired first, then current");
    assert!(lazy.close().is_empty(), "a second close hands back nothing");
}

#[tokio::test(start_paused = true)]
async fn failed_refresh_keeps_previous_generation_and_retries_next_call() {
    let s = script(vec![Step::Value(1), Step::Fail, Step::Value(3)]);
    let lazy = node(&s);
    lazy.ensure().await.unwrap();
    tokio::time::advance(REFRESH).await;
    let err = lazy.ensure().await.unwrap_err();
    assert_eq!(
        err.to_string(),
        "blackstone control stage=decrypt last=none cause=unclassified http=0 business=unknown message=redacted"
    );
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert_eq!(*lazy.snapshot().unwrap(), Gen(1), "a failed refresh publishes nothing");
    lazy.ensure().await.unwrap();
    assert_eq!(s.calls.load(Ordering::SeqCst), 3, "the old stamp stays stale, so the next call fetches");
    assert_eq!(*lazy.snapshot().unwrap(), Gen(3));
}

#[tokio::test(start_paused = true)]
async fn first_failure_is_not_cached() {
    let s = script(vec![Step::Fail, Step::Value(2)]);
    let lazy = node(&s);
    assert!(lazy.ensure().await.is_err());
    assert!(lazy.snapshot().is_err());
    assert!(lazy.published().is_none());
    lazy.ensure().await.unwrap();
    assert_eq!(*lazy.snapshot().unwrap(), Gen(2));
}

#[tokio::test(start_paused = true)]
async fn last_caller_leaving_cancels_and_next_caller_starts_fresh() {
    let s = script(vec![Step::Hang, Step::Value(2)]);
    let lazy = node(&s);
    let gone = tokio::time::timeout(Duration::from_millis(10), lazy.ensure()).await;
    assert!(gone.is_err());
    settle().await;
    assert!(s.abandoned.load(Ordering::SeqCst), "the abandoned fetch was cancelled");
    lazy.ensure().await.unwrap();
    assert_eq!(s.calls.load(Ordering::SeqCst), 2);
    assert_eq!(*lazy.snapshot().unwrap(), Gen(2));
}

#[tokio::test(start_paused = true)]
async fn one_caller_leaving_does_not_cancel_the_others() {
    let gate = Arc::new(Notify::new());
    let s = script(vec![Step::Gate(gate.clone(), 5)]);
    let lazy = Arc::new(node(&s));
    let stay = {
        let lazy = lazy.clone();
        tokio::spawn(async move { lazy.ensure().await })
    };
    settle().await;
    assert!(tokio::time::timeout(Duration::from_millis(10), lazy.ensure()).await.is_err());
    settle().await;
    assert!(!s.abandoned.load(Ordering::SeqCst));
    gate.notify_one();
    stay.await.unwrap().unwrap();
    assert_eq!(s.calls.load(Ordering::SeqCst), 1);
    assert_eq!(*lazy.snapshot().unwrap(), Gen(5));
}

#[tokio::test(start_paused = true)]
async fn budget_bounds_a_hanging_fetch() {
    let s = script(vec![Step::Hang]);
    let lazy = node(&s);
    let start = Instant::now();
    let err = lazy.ensure().await.unwrap_err();
    assert!(start.elapsed() >= INIT_BUDGET && start.elapsed() < INIT_BUDGET + Duration::from_millis(5));
    assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    assert_eq!(
        err.to_string(),
        "blackstone control stage=node-selection last=none cause=deadline http=0 business=unknown message=redacted"
    );
    assert!(lazy.published().is_none());
}

#[tokio::test(start_paused = true)]
async fn close_during_fetch_publishes_nothing_and_rejects_later_calls() {
    let gate = Arc::new(Notify::new());
    let s = script(vec![Step::Gate(gate.clone(), 9)]);
    let lazy = Arc::new(node(&s));
    let waiting = {
        let lazy = lazy.clone();
        tokio::spawn(async move { lazy.ensure().await })
    };
    settle().await;
    assert!(lazy.close().is_empty());
    let err = waiting.await.unwrap().unwrap_err();
    assert!(err.to_string().contains("stage=node-selection") && err.to_string().contains("cause=cancellation"));
    assert!(s.abandoned.load(Ordering::SeqCst));
    assert_eq!(lazy.ensure().await.unwrap_err().kind(), io::ErrorKind::NotConnected);
    assert!(lazy.snapshot().is_err());
}

#[tokio::test(start_paused = true)]
async fn engine_stop_ends_waiters() {
    let stop = CancellationToken::new();
    let s = script(vec![Step::Hang]);
    let inner = s.clone();
    let lazy = Lazy::new(Tasks::current(TaskTracker::new(), stop.clone()), move || {
        inner.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(std::future::pending::<io::Result<Gen>>())
    });
    let lazy = Arc::new(lazy);
    let waiting = {
        let lazy = lazy.clone();
        tokio::spawn(async move { lazy.ensure().await })
    };
    settle().await;
    stop.cancel();
    let err = waiting.await.unwrap().unwrap_err();
    assert!(err.to_string().contains("cause=cancellation"));
    assert!(lazy.published().is_none());
}
