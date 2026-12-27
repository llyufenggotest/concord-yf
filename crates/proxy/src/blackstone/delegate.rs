//! The rest of Go `initialize` and the client half of `transportSnapshot`
//! (adapter/outbound/xhttp.go, `newBlackstoneVless` in blackstone_vless.go): what a fetched
//! generation dials through.
//!
//! After the keyword filter, every kept VLESS leaf must build its delegate before the race, so a
//! fast bad leaf cannot win and a slow good one cannot hide a bad one. The winner then gets its
//! delegate: VLESS keyed `uuid#blackstone`, SS keyed `password#BLACKSTONE`, anything else the
//! Blackstone stream/packet transport. The parent node's dialer options (Go `BasicOption`) replace
//! whatever the fetched leaf carried, so a response can never pick its own `dialer-proxy`,
//! interface or mark. A legacy SS winner keeps only server, port, password and cipher (Go builds
//! it without UDP or UoT); a device-bound one keeps the exact leaf's UDP settings.

use std::future::Future;
use std::io;
use std::sync::Arc;

use concord_common::{Address, BoxStream, Outbound};
use concord_config::proxy::{CommonOpts, IpVersionPref, ProxyKind};
use concord_config::{Capabilities, Map, ProxyParse, parse_proxy};
use serde_json::Value;

use super::control::RealConfig;
use super::leaf::{LeafError, selected_ss};
use super::select::{matched, ping_race};
use super::transport::Client;
use crate::ctx::BuildCtx;

/// The Go `BasicOption` keys a fetched VLESS leaf may carry; the parent's values replace them.
const BASIC_KEYS: [&str; 6] = ["tfo", "mptcp", "interface-name", "routing-mark", "ip-version", "dialer-proxy"];

/// The dynamic node a generation is built for.
pub(crate) struct Parent<'a> {
    pub(crate) name: &'a str,
    pub(crate) common: &'a CommonOpts,
    /// Go `blackstoneDeviceContext`: both `device_id` and `device_name` are set.
    pub(crate) device: bool,
}

/// What the selected leaf dials through.
pub(crate) enum Route {
    /// Go `*Vless` with `dialBlackstoneContext` / `listenBlackstoneContext`.
    Vless(Arc<dyn Outbound>),
    /// Go `*ShadowSocks` keyed `#BLACKSTONE`.
    Ss(Arc<dyn Outbound>),
    /// Go `blackstone.Client`. Go builds it on the first dial and fails that dial (not the
    /// generation) when the leaf's key is bad; the failure is kept to hand to each dial.
    Transport(Result<Arc<Client>, (io::ErrorKind, String)>),
}

/// One fetched generation: the chosen leaf and its route.
pub(crate) struct Generation {
    pub(crate) best: RealConfig,
    pub(crate) route: Route,
}

impl Generation {
    /// Go `transportSnapshot`'s client, for the transport route.
    pub(crate) fn client(&self) -> Option<io::Result<Arc<Client>>> {
        match &self.route {
            Route::Transport(Ok(client)) => Some(Ok(client.clone())),
            Route::Transport(Err((kind, text))) => Some(Err(io::Error::new(*kind, text.clone()))),
            Route::Vless(_) | Route::Ss(_) => None,
        }
    }

    /// The delegate outbound of a VLESS or SS leaf.
    pub(crate) fn delegate(&self) -> Option<&Arc<dyn Outbound>> {
        match &self.route {
            Route::Vless(outbound) | Route::Ss(outbound) => Some(outbound),
            Route::Transport(_) => None,
        }
    }
}

fn leaf_failure(err: LeafError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, err.to_string())
}

/// Go `BasicOption` of the parent node, in its tag spelling. A zero field is left out, as the
/// Go struct copy leaves it zero.
pub(crate) fn basic(common: &CommonOpts) -> Map {
    let mut map = Map::new();
    if common.tfo {
        map.insert("tfo".into(), Value::Bool(true));
    }
    if common.mptcp {
        map.insert("mptcp".into(), Value::Bool(true));
    }
    if !common.interface_name.is_empty() {
        map.insert("interface-name".into(), Value::String(common.interface_name.clone()));
    }
    if common.routing_mark != 0 {
        map.insert("routing-mark".into(), Value::from(common.routing_mark));
    }
    if common.ip_version != IpVersionPref::Dual {
        map.insert("ip-version".into(), Value::String(common.ip_version.as_str().into()));
    }
    if !common.dialer_proxy.is_empty() {
        map.insert("dialer-proxy".into(), Value::String(common.dialer_proxy.clone()));
    }
    map
}

/// Go `newBlackstoneVless`: the decoded leaf option with the parent's dialer options and the
/// name `<node>_vless`. Any refusal is Go's closed-vocabulary `node-capability` text.
pub(crate) fn vless(cfg: &RealConfig, parent: &Parent<'_>, ctx: &BuildCtx) -> io::Result<Arc<dyn Outbound>> {
    let Some(option) = cfg.vless.as_ref() else {
        return Err(leaf_failure(LeafError::Capability("vless-fields")));
    };
    let refuse = || leaf_failure(LeafError::VlessCapability);
    let network = option.get("network").and_then(Value::as_str).unwrap_or_default();
    let flow = option.get("flow").and_then(Value::as_str).unwrap_or_default();
    if !matches!(network, "" | "tcp" | "ws" | "http" | "h2" | "grpc" | "xhttp")
        || !matches!(flow, "" | "xtls-rprx-vision")
    {
        return Err(refuse());
    }
    let mut node = option.clone();
    for key in BASIC_KEYS {
        node.remove(key);
    }
    node.extend(basic(parent.common));
    node.insert("name".into(), Value::String(format!("{}_vless", parent.name)));
    node.insert("type".into(), Value::String("vless".into()));
    let Ok(ProxyParse::Ok(def)) = parse_proxy(&node, &Capabilities::full()) else {
        return Err(refuse());
    };
    let ProxyKind::Vless(opts) = &def.kind else {
        return Err(refuse());
    };
    crate::vless::build(&def, opts, ctx).map_err(|_| refuse())
}

/// Go `initialize`'s legacy SS delegate: no UDP or UoT, and a port that does not parse is 0.
fn legacy_ss(cfg: &RealConfig, parent: &Parent<'_>, ctx: &BuildCtx) -> io::Result<Arc<dyn Outbound>> {
    let mut node = basic(parent.common);
    node.insert("name".into(), Value::String(format!("{}_ss", parent.name)));
    node.insert("type".into(), Value::String("ss".into()));
    node.insert("server".into(), Value::String(cfg.server.clone()));
    node.insert("port".into(), Value::from(cfg.port.parse::<i64>().unwrap_or(0)));
    node.insert("password".into(), Value::String(format!("{}#BLACKSTONE", cfg.password)));
    node.insert("cipher".into(), Value::String(cfg.cipher.clone()));
    let invalid = |text: String| io::Error::new(io::ErrorKind::InvalidInput, text);
    let def = match parse_proxy(&node, &Capabilities::full()) {
        Ok(ProxyParse::Ok(def)) => def,
        Ok(ProxyParse::Quarantined { reason, .. }) => return Err(invalid(format!("ss initialize error: {reason}"))),
        Err(err) => return Err(invalid(format!("ss initialize error: {err}"))),
    };
    let ProxyKind::Ss(opts) = &def.kind else {
        return Err(invalid("ss initialize error".into()));
    };
    crate::ss::build(&def, opts, ctx).map_err(|err| invalid(format!("ss initialize error: {err}")))
}

/// The route of the race winner (Go `initialize` after `pingRace`).
pub(crate) fn route(best: &RealConfig, parent: &Parent<'_>, ctx: &BuildCtx) -> io::Result<Route> {
    match best.kind.as_str() {
        "vless" => vless(best, parent, ctx).map(Route::Vless),
        "ss" if parent.device => selected_ss(best, &format!("{}_ss", parent.name), &basic(parent.common), ctx)
            .map(Route::Ss)
            .map_err(leaf_failure),
        "ss" => legacy_ss(best, parent, ctx).map(Route::Ss),
        _ => Ok(Route::Transport(
            Client::new(&best.password, &best.cipher, &best.tcp_fake, &best.udp_fake)
                .map_err(|err| (err.kind(), err.to_string())),
        )),
    }
}

/// Go `initialize` from the fetched leaves on: keyword filter, VLESS proofs, `pingRace` through
/// the node's own `dial`, then the winner's route.
pub(crate) async fn prepare<D, F>(
    all: Vec<RealConfig>,
    parent: &Parent<'_>,
    ctx: &BuildCtx,
    dial: &D,
) -> io::Result<Generation>
where
    D: Fn(Address) -> F,
    F: Future<Output = io::Result<BoxStream>>,
{
    let kept = matched(parent.name, parent.device, all)?;
    for cfg in kept.iter().filter(|cfg| cfg.kind == "vless") {
        // Built and dropped: construction dials nothing.
        drop(vless(cfg, parent, ctx)?);
    }
    let best = ping_race(dial, kept).await?;
    let route = route(&best, parent, ctx)?;
    Ok(Generation { best, route })
}

#[cfg(test)]
#[path = "delegate_tests.rs"]
mod tests;
