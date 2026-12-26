//! The FlClashYF Oix Snell dial (Go `adapter/outbound/snell.go`): the managed server name
//! is signed with Oix DNS-Auth, then `ech-tls` runs uTLS with ECH and ALPN `snell-ech/1`
//! (plus `h2` with legacy fallback); the v4 stream then carries identity v2 bound to the
//! TLS exporter, or v1 on the legacy ALPN or identity version 1. Plain v4 with `identity`
//! carries v1.

use std::io;

use concord_common::{Address, BoxStream, DialCx};
use concord_config::proxy::{SnellOpts, TlsOpts};
use concord_tls::TlsConnector;

use super::identity::{EXPORTER_LABEL, EXPORTER_LEN, Identity, v1_header};
use crate::ctx::{BuildCtx, BuildError};
use crate::node::Link;
use crate::oix_dns_auth;
use crate::tlsmap::{TlsSpec, connector};

const ALPN: &[u8] = b"snell-ech/1";
const LEGACY_ALPN: &[u8] = b"h2";

pub(super) struct OixDial {
    /// The server name signed by DNS-Auth before each dial; `None` for an unmanaged host.
    managed_host: Option<(String, u16)>,
    ech: Option<EchTls>,
    /// Identity on a v4 stream without ech-tls.
    plain_identity: bool,
}

struct EchTls {
    connector: TlsConnector,
    host: String,
    identity_version: u8,
    legacy_fallback: bool,
}

fn managed(host: &str) -> bool {
    let host = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
    oix_dns_auth::MANAGED_SUFFIXES
        .iter()
        .any(|suffix| host == *suffix || host.ends_with(&format!(".{suffix}")))
}

impl OixDial {
    pub(super) fn build(
        opts: &SnellOpts,
        version: u32,
        ctx: &BuildCtx,
    ) -> Result<Option<OixDial>, BuildError> {
        let identity = version == 4 && opts.identity == Some(true);
        if !opts.oix && !identity {
            return Ok(None);
        }
        let ech = match &opts.ech_tls {
            Some(tls) if opts.obfs_mode == "ech-tls" => {
                let mut list = tls.ech_config.clone();
                if list.is_empty() {
                    list = crate::ctx::read_profile_file(ctx.home.as_deref(), &tls.ech_config_file)
                        .map_err(|err| {
                            BuildError::invalid(format!("read ech-config-file failed: {err}"))
                        })?;
                }
                if list.len() < 4 {
                    return Err(BuildError::invalid("ech config list is empty"));
                }
                let mut alpn = vec![String::from_utf8_lossy(ALPN).into_owned()];
                if tls.legacy_fallback {
                    alpn.push(String::from_utf8_lossy(LEGACY_ALPN).into_owned());
                }
                let node_tls = TlsOpts {
                    enabled: true,
                    server_name: tls.host.clone(),
                    alpn: alpn.clone(),
                    alpn_set: true,
                    fingerprint: tls.fingerprint.clone(),
                    certificate: tls.certificate.clone(),
                    private_key: tls.private_key.clone(),
                    name_cert_verify: tls.name_cert_verify.clone(),
                    client_fingerprint: tls.client_fingerprint.clone(),
                    ech: Some(concord_config::proxy::EchOpts {
                        enable: true,
                        config: base64_std(&list),
                        query_server_name: String::new(),
                    }),
                    ..TlsOpts::default()
                };
                let spec = TlsSpec {
                    sni: tls.host.clone(),
                    alpn,
                };
                Some(EchTls {
                    connector: connector(&node_tls, spec, ctx, false)?,
                    host: tls.host.clone(),
                    identity_version: tls.identity_version,
                    legacy_fallback: tls.legacy_fallback,
                })
            }
            _ => None,
        };
        Ok(Some(OixDial {
            managed_host: (opts.oix && managed(&opts.server))
                .then(|| (opts.server.clone(), opts.port)),
            ech,
            plain_identity: identity,
        }))
    }

    fn transport_address(&self, link: &Link) -> io::Result<Address> {
        let Some((host, port)) = &self.managed_host else {
            return Ok(link.server.clone());
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
        let signed = oix_dns_auth::host(
            host,
            oix_dns_auth::build_seed(),
            oix_dns_auth::MANAGED_SUFFIXES,
            now,
        )?;
        Ok(Address::new(&signed, *port))
    }

    pub(super) async fn open(
        &self,
        link: &Link,
        cx: &DialCx<'_>,
        psk: &[u8],
    ) -> io::Result<(BoxStream, Option<Identity>)> {
        let server = self.transport_address(link)?;
        let raw = link.egress.dial(cx, &server).await?;
        let Some(ech) = &self.ech else {
            let scope = concord_transport::DialScope::from_cx(cx);
            let raw = link.stack.apply(raw, &link.transport_host, &scope).await?;
            return Ok((raw, self.plain_identity.then(|| Identity::V1(v1_header(psk)))));
        };
        let export = if ech.identity_version == 2 { EXPORTER_LEN } else { 0 };
        let label = std::str::from_utf8(EXPORTER_LABEL).unwrap_or_default();
        let (conn, facts) = ech
            .connector
            .connect_exporting(raw, &ech.host, label, export)
            .await?;
        if !facts.ech_accepted {
            return Err(io::Error::other("snell ech-tls handshake did not accept ECH"));
        }
        let alpn = facts.alpn.as_deref().unwrap_or_default();
        if alpn == LEGACY_ALPN && !ech.legacy_fallback {
            return Err(io::Error::other("snell ech-tls legacy ALPN was not enabled"));
        }
        if alpn != ALPN && alpn != LEGACY_ALPN {
            return Err(io::Error::other(format!(
                "snell ech-tls negotiated ALPN {:?}",
                String::from_utf8_lossy(alpn)
            )));
        }
        let identity = match <[u8; EXPORTER_LEN]>::try_from(facts.exporter.as_slice()) {
            Ok(exporter) if alpn == ALPN && ech.identity_version == 2 => Identity::V2 { exporter },
            _ => Identity::V1(v1_header(psk)),
        };
        Ok((Box::new(conn), Some(identity)))
    }
}

fn base64_std(data: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_cloud_nodes_hosts_are_managed() {
        assert!(managed("a.cloud-nodes.com"));
        assert!(managed("CLOUD-NODES.com."));
        assert!(!managed("cloud-nodes.com.evil"));
        assert!(!managed("1.2.3.4"));
    }
}
