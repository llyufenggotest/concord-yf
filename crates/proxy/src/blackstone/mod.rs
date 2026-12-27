//! FlClashYF dynamic `xhttp` / `Blackstone` nodes (Go `adapter/outbound/xhttp.go`).

#[allow(dead_code, reason = "wired into the dynamic node by the next step")]
pub(crate) mod api;
#[allow(dead_code, reason = "wired into the dynamic node by the next step")]
pub(crate) mod control;
#[allow(dead_code, reason = "wired into the dynamic node by the next step")]
pub(crate) mod delegate;
#[allow(dead_code, reason = "wired into the dynamic node by the next step")]
pub(crate) mod fetch;
#[allow(dead_code, reason = "wired into the dynamic node by the next step")]
pub(crate) mod lazy;
mod node;
#[allow(dead_code, reason = "wired into the dynamic node by the next step")]
pub(crate) mod leaf;
#[allow(dead_code, reason = "wired into the dynamic node by the next step")]
pub(crate) mod select;
#[allow(dead_code, reason = "wired into the dynamic node by the next step")]
pub(crate) mod selection;
#[allow(dead_code, reason = "wired into the dynamic node by the next step")]
pub(crate) mod transport;
#[allow(dead_code, reason = "wired into the dynamic node by the next step")]
pub(crate) mod vless;

pub(crate) use node::build;

#[cfg(test)]
#[path = "e2e_tests.rs"]
mod e2e_tests;
