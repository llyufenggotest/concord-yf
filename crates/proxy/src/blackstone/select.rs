//! The node choice of Go `initialize` (adapter/outbound/xhttp.go): the name keyword filter and
//! `pingRace`.
//!
//! A legacy node named `HK#01|IPLC` keeps only the fetched leaves whose name, with Unicode
//! whitespace removed, contains every keyword (`#`, `-` and `|` split keywords, matching is
//! case sensitive). A device-bound node, a single leaf or an unnamed node keeps every leaf. When
//! more than one leaf is left, each is dialed over TCP at once with a 3s cap and the first to
//! connect wins; the others are cancelled. When none connects, the first failure to arrive gives
//! the cause.

use std::future::Future;
use std::io;
use std::time::Duration;

use concord_common::{Address, BoxStream};
use futures_util::stream::{FuturesUnordered, StreamExt};

use super::api;
use super::control::RealConfig;

/// Go `pingRace`: the dial of one candidate.
pub(crate) const PING_DIAL: Duration = Duration::from_secs(3);

/// Go `blackstoneStageError("node-selection", err)`.
fn selection(kind: io::ErrorKind, cause: &str) -> io::Error {
    api::failure(kind, "node-selection", "none", cause, 0, "unknown")
}

/// Go `initialize`'s keyword filter. `device` is Go `blackstoneDeviceContext`.
pub(crate) fn matched(node_name: &str, device: bool, all: Vec<RealConfig>) -> io::Result<Vec<RealConfig>> {
    let filter = !device && all.len() != 1 && !node_name.is_empty();
    let cleaned: String = node_name
        .chars()
        .map(|c| if matches!(c, '#' | '-' | '|') { ' ' } else { c })
        .collect();
    let keywords: Vec<&str> = cleaned.split_whitespace().collect();
    let kept: Vec<RealConfig> = all
        .into_iter()
        .filter(|cfg| {
            if !filter {
                return true;
            }
            // Only the candidate's whitespace is ignored; keywords stay as written.
            let candidate: String = cfg.name.split_whitespace().collect();
            keywords.iter().all(|kw| candidate.contains(kw))
        })
        .collect();
    if kept.is_empty() {
        // errors.New("no target node matched") classifies as unclassified.
        return Err(selection(io::ErrorKind::NotFound, "unclassified"));
    }
    Ok(kept)
}

/// Go `pingRace` through `dial` (the node's own dialer, never the probe dialer).
pub(crate) async fn ping_race<D, F>(dial: &D, mut configs: Vec<RealConfig>) -> io::Result<RealConfig>
where
    D: Fn(Address) -> F,
    F: Future<Output = io::Result<BoxStream>>,
{
    if configs.len() == 1
        && let Some(only) = configs.pop()
    {
        return Ok(only);
    }
    let mut racing: FuturesUnordered<_> = configs
        .into_iter()
        .map(|cfg| async move {
            let result = match cfg.port.parse::<u16>() {
                Ok(port) => tokio::time::timeout(PING_DIAL, dial(Address::new(&cfg.server, port)))
                    .await
                    .unwrap_or_else(|_| Err(io::Error::from(io::ErrorKind::TimedOut))),
                Err(_) => Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid port")),
            };
            // A connected probe is closed at once.
            (cfg, result.map(drop))
        })
        .collect();
    let mut first: Option<io::Error> = None;
    while let Some((cfg, result)) = racing.next().await {
        match result {
            Ok(()) => return Ok(cfg),
            Err(err) => {
                if first.is_none() {
                    first = Some(err);
                }
            }
        }
    }
    Err(match first {
        Some(err) => selection(err.kind(), api::cause_class(&err)),
        None => selection(io::ErrorKind::NotFound, "unclassified"),
    })
}

#[cfg(test)]
#[path = "select_tests.rs"]
mod tests;
