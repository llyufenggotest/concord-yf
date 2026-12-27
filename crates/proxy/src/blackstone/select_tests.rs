use std::pin::Pin;
use std::sync::{Arc, Mutex};

use concord_common::sync::lock;
use tokio::time::Instant;

use super::*;

const NO_MATCH: &str =
    "blackstone control stage=node-selection last=none cause=unclassified http=0 business=unknown message=redacted";

fn cfg(name: &str, server: &str) -> RealConfig {
    RealConfig { name: name.into(), kind: "ss".into(), server: server.into(), port: "443".into(), ..RealConfig::default() }
}

fn names(list: &[RealConfig]) -> Vec<&str> {
    list.iter().map(|c| c.name.as_str()).collect()
}

type DialFuture = Pin<Box<dyn Future<Output = io::Result<BoxStream>> + Send>>;

/// A scripted dialer keyed by server text: `ok-<ms>` connects after ms, `refuse-<ms>` fails
/// after ms, anything else never answers. Every dialed address is logged.
fn dialer(log: Arc<Mutex<Vec<Address>>>) -> impl Fn(Address) -> DialFuture {
    move |addr: Address| {
        lock(&log).push(addr.clone());
        let host = addr.domain().unwrap_or("hang").to_string();
        Box::pin(async move {
            let (verb, ms) = host.split_once('-').unwrap_or(("hang", "0"));
            let ms: u64 = ms.parse().unwrap_or(0);
            match verb {
                "ok" => {
                    tokio::time::sleep(Duration::from_millis(ms)).await;
                    let (near, _far) = tokio::io::duplex(64);
                    Ok(Box::new(near) as BoxStream)
                }
                "refuse" => {
                    tokio::time::sleep(Duration::from_millis(ms)).await;
                    Err(io::Error::from(io::ErrorKind::ConnectionRefused))
                }
                _ => std::future::pending().await,
            }
        })
    }
}

#[test]
fn keywords_match_like_go() {
    let all = vec![
        cfg("HK 01 IPLC x", "a"),
        cfg("香港 HK\u{3000}01\tIPLCx", "b"),
        cfg("HK 02 IPLC x", "c"),
        cfg("hk 01 iplc x", "d"),
        // A zero-width space is not whitespace in Go or Rust, so it splits `01`.
        cfg("HK 0\u{200b}1 IPLC x", "e"),
    ];
    let kept = matched("HK#01|IPLC-x", false, all).unwrap();
    assert_eq!(names(&kept), ["HK 01 IPLC x", "香港 HK\u{3000}01\tIPLCx"]);
}

#[test]
fn single_device_or_unnamed_node_keeps_every_leaf() {
    let one = vec![cfg("JP", "a")];
    assert_eq!(names(&matched("HK", false, one).unwrap()), ["JP"]);
    let two = || vec![cfg("JP", "a"), cfg("US", "b")];
    assert_eq!(names(&matched("HK", true, two()).unwrap()), ["JP", "US"]);
    assert_eq!(names(&matched("", false, two()).unwrap()), ["JP", "US"]);
    assert_eq!(names(&matched("#-|", false, two()).unwrap()), ["JP", "US"]);
}

#[test]
fn no_match_is_a_node_selection_failure() {
    let err = matched("HK", false, vec![cfg("JP", "a"), cfg("US", "b")]).unwrap_err();
    assert_eq!(err.to_string(), NO_MATCH);
    let err = matched("HK", false, Vec::new()).unwrap_err();
    assert_eq!(err.to_string(), NO_MATCH);
}

#[tokio::test(start_paused = true)]
async fn single_candidate_is_not_dialed() {
    let log = Arc::new(Mutex::new(Vec::new()));
    let best = ping_race(&dialer(log.clone()), vec![cfg("only", "hang")]).await.unwrap();
    assert_eq!(best.name, "only");
    assert!(lock(&log).is_empty());
}

#[tokio::test(start_paused = true)]
async fn fastest_reachable_candidate_wins() {
    let log = Arc::new(Mutex::new(Vec::new()));
    let start = Instant::now();
    let list = vec![cfg("slow", "ok-300"), cfg("refused", "refuse-10"), cfg("fast", "ok-100"), cfg("dead", "hang")];
    let best = ping_race(&dialer(log.clone()), list).await.unwrap();
    assert_eq!(best.name, "fast");
    let took = start.elapsed();
    assert!(took >= Duration::from_millis(100) && took < Duration::from_millis(300), "{took:?}");
    assert_eq!(lock(&log).len(), 4, "every candidate is dialed at once");
}

#[tokio::test(start_paused = true)]
async fn all_failing_reports_the_first_failure_to_arrive() {
    let log = Arc::new(Mutex::new(Vec::new()));
    let start = Instant::now();
    let err = ping_race(&dialer(log.clone()), vec![cfg("dead", "hang"), cfg("refused", "refuse-10")])
        .await
        .unwrap_err();
    assert_eq!(err.to_string(), NO_MATCH);
    let took = start.elapsed();
    assert!(took >= PING_DIAL && took < PING_DIAL + Duration::from_millis(50), "the race waits for the capped dial: {took:?}");

    let start = Instant::now();
    let err = ping_race(&dialer(log), vec![cfg("a", "hang"), cfg("b", "hang")]).await.unwrap_err();
    assert_eq!(
        err.to_string(),
        "blackstone control stage=node-selection last=none cause=deadline http=0 business=unknown message=redacted"
    );
    assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    let took = start.elapsed();
    assert!(took >= PING_DIAL && took < PING_DIAL + Duration::from_millis(50), "{took:?}");
}

#[tokio::test(start_paused = true)]
async fn each_candidate_dials_its_server_and_port() {
    let log = Arc::new(Mutex::new(Vec::new()));
    let mut v4 = cfg("v4", "192.0.2.1");
    v4.port = "8443".into();
    let v6 = cfg("v6", "2001:db8::1");
    let mut bad = cfg("bad", "ok-0");
    bad.port = "x".into();
    // IP candidates fall to the dialer's default branch and never answer; the bad port fails
    // without a dial, so the race ends at the cap.
    let err = ping_race(&dialer(log.clone()), vec![v4, v6, bad]).await.unwrap_err();
    assert!(err.to_string().contains("stage=node-selection"));
    let dialed = lock(&log).clone();
    assert_eq!(dialed, [Address::new("192.0.2.1", 8443), Address::new("2001:db8::1", 443)]);
}
