//! The `GridSite` lifecycle: which phase a reconcile moves a site to, and why.
//!
//! ```text
//!   Pending --reconcile--> Discovered* --reconcile--> Connecting --probe--> Active
//!      |                                                  ^  ^                |
//!      +--reconcile (declared, both endpoints)------------+  +--probe--  Unreachable
//! ```
//!
//! `*` the `GridNetwork` controller writes `Discovered`. Every rule is in the spec
//! below; `facts` computes what the guards read.

use machine::machine;

use super::{gossip_address_refused, is_declared};
use crate::{
    cli::Membership,
    crd::grid_site::{GridSite, GridSitePhase},
    resources::gateway_probe::GatewayProbeOutcome,
};

machine! {
    state enum GridSitePhase;

    facts {
        declared;       // a declared site under Local membership
        has_gateway;    // spec.gatewayEndpoint.address is set
        has_signals;    // the site has a dialable signals endpoint
        gossip_refused; // a discovered stub whose gossiped address the dial guard refuses
        edited;         // the spec changed since the status was written
    }

    events {
        reconcile;                  // controller ran, no probe
        probe: GatewayProbeOutcome; // controller ran and probed
    }

    event Verified reason TlsVerified: "TLS handshake verified: chain, identity, and pin valid";
    // Recorded, not acted on: the live leaf already matched a pin.
    event AdvertisedCertificateMismatch reason AdvertisedCertMismatch:
        "SWIM-advertised certificate does not match any configured pin; live leaf verified";
    event AddressMissing reason GatewayAddressMissing: "no gateway address configured";
    event ConnectTimeout reason ConnectTimeout: "TCP connect timed out";
    event ConnectionFailed reason ConnectionFailed: "TCP connection failed";
    event PlaintextUnreachable reason PlaintextUnreachable: "TCP probe failed";
    event PlaintextReachable reason IdentityVerificationRequired:
        "TCP endpoint is reachable but did not provide identity-verified TLS";
    event HandshakeTimeout reason HandshakeTimeout: "TLS handshake timed out";
    event TrustMaterialMissing reason TrustMaterialMissing: "required trust material not available";
    event TrustMaterialInvalid reason TrustMaterialInvalid: "trust material is structurally invalid";
    event TlsProtocolError reason TlsProtocolError: "TLS handshake failed at protocol level";
    event UntrustedIssuer reason UntrustedIssuer: "server cert does not chain to Grid CA";
    event IdentityMismatch reason IdentityMismatch: "server cert SAN does not match serverName";
    event CertificateExpired reason CertificateExpired: "server certificate has expired";
    event CertificateNotYetValid reason CertificateNotYetValid: "server certificate is not yet valid";
    event PinMismatch reason PinMismatch: "server cert fingerprint does not match any configured pin";

    events Trusted = Verified | AdvertisedCertificateMismatch;
    events Unreached = AddressMissing | ConnectTimeout | ConnectionFailed | PlaintextUnreachable;
    events Untrusted = PlaintextReachable | HandshakeTimeout | TrustMaterialMissing | TrustMaterialInvalid
        | TlsProtocolError | UntrustedIssuer | IdentityMismatch | CertificateExpired | CertificateNotYetValid
        | PinMismatch;

    state Pending:
        on reconcile:
            when declared and has_gateway and has_signals
                => Connecting reason EndpointsDeclared:
                    "gateway and signals endpoints declared; awaiting control-plane trust verification"
            when declared and not has_gateway
                => Pending reason GatewayAddressMissing:
                    "no gateway endpoint declared; set spec.gatewayEndpoint.address"
            when declared
                => Pending reason SignalsAddressMissing:
                    "no dialable signals endpoint; set spec.signalsEndpoint or a dialable spec.gatewayEndpoint.address"
            otherwise
                => Pending reason AwaitingDiscovery:
                    "site record created; waiting for SWIM discovery to advance to Discovered"

    state Discovered:
        on reconcile:
            when gossip_refused
                => Discovered reason GossipedAddressRefused:
                    "gossiped address is not a dialable literal IP:port; set spec.gatewayEndpoint.address"
            when has_gateway
                => Connecting reason GatewayAddressKnown:
                    "gateway address present; awaiting control-plane trust verification"
            otherwise
                => Discovered reason GatewayAddressMissing:
                    "gateway address not yet available; cannot advance to Connecting"

    state Connecting:
        on Trusted:
            when gossip_refused
                => Discovered reason GossipedAddressRefused:
                    "gossiped address is not a dialable literal IP:port; set spec.gatewayEndpoint.address"
            otherwise => Active
        on Unreached:
            when gossip_refused
                => Discovered reason GossipedAddressRefused:
                    "gossiped address is not a dialable literal IP:port; set spec.gatewayEndpoint.address"
            otherwise => Connecting
        on Untrusted:
            when gossip_refused
                => Discovered reason GossipedAddressRefused:
                    "gossiped address is not a dialable literal IP:port; set spec.gatewayEndpoint.address"
            otherwise => Connecting

    state Active:
        on Trusted:
            when gossip_refused
                => Discovered reason GossipedAddressRefused:
                    "gossiped address is not a dialable literal IP:port; set spec.gatewayEndpoint.address"
            otherwise => Active
        on Unreached:
            when gossip_refused
                => Discovered reason GossipedAddressRefused:
                    "gossiped address is not a dialable literal IP:port; set spec.gatewayEndpoint.address"
            // Unreachable keeps a verified spec routable, so an unverified edit cannot hold it.
            when edited
                => Connecting reason SpecUnverified: "gateway endpoint changed and no probe has verified it"
            otherwise => Unreachable
        on Untrusted:
            when gossip_refused
                => Discovered reason GossipedAddressRefused:
                    "gossiped address is not a dialable literal IP:port; set spec.gatewayEndpoint.address"
            otherwise => Connecting

    state Unreachable:
        on Trusted:
            when gossip_refused
                => Discovered reason GossipedAddressRefused:
                    "gossiped address is not a dialable literal IP:port; set spec.gatewayEndpoint.address"
            otherwise => Active
        on Unreached:
            when gossip_refused
                => Discovered reason GossipedAddressRefused:
                    "gossiped address is not a dialable literal IP:port; set spec.gatewayEndpoint.address"
            when edited
                => Connecting reason SpecUnverified: "gateway endpoint changed and no probe has verified it"
            otherwise => Unreachable
        on Untrusted:
            when gossip_refused
                => Discovered reason GossipedAddressRefused:
                    "gossiped address is not a dialable literal IP:port; set spec.gatewayEndpoint.address"
            otherwise => Connecting

    state Left:
        on reconcile:
            otherwise => Left reason Left: "site has left the grid"
}

/// The facts the lifecycle reads from `site` under `membership`.
pub(super) fn facts(site: &GridSite, membership: Membership) -> Facts {
    let has_gateway = site
        .spec
        .gateway_endpoint
        .as_ref()
        .is_some_and(|endpoint| !endpoint.address.trim().is_empty());
    let edited = site
        .status
        .as_ref()
        .is_some_and(|status| status.observed_generation != site.metadata.generation.unwrap_or(0));

    Facts::new(|fact| match fact {
        Fact::Declared => membership == Membership::Local && is_declared(site),
        Fact::HasGateway => has_gateway,
        Fact::HasSignals => site.signals_endpoint(None).is_some(),
        Fact::GossipRefused => gossip_address_refused(site),
        Fact::Edited => edited,
    })
}

/// The lifecycle event for a reconcile of a site in `phase`.
///
/// A phase that is probed takes the probe's `outcome`; none means no address to probe.
pub(super) fn event<'outcome>(
    phase: &GridSitePhase,
    outcome: Option<&'outcome GatewayProbeOutcome>,
) -> Event<'outcome> {
    if !accepts(phase).contains(&EventKind::Probe) {
        return Event::Reconcile;
    }

    Event::Probe(outcome.unwrap_or(&GatewayProbeOutcome::AddressMissing))
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use super::{Fact, Facts, MERMAID, TABLE, event, step};
    use crate::{crd::grid_site::GridSitePhase, resources::gateway_probe::MAX_STATUS_MESSAGE_LEN};

    #[test]
    fn every_phase_accepts_the_event_it_is_given() {
        let phases = [
            GridSitePhase::Pending,
            GridSitePhase::Discovered,
            GridSitePhase::Connecting,
            GridSitePhase::Active,
            GridSitePhase::Unreachable,
            GridSitePhase::Left,
        ];
        let none = Facts::new(|_: Fact| false);
        for phase in phases {
            assert!(step(&phase, event(&phase, None), none).is_some(), "{phase:?}");
        }
    }

    #[test]
    fn the_docs_show_the_table() {
        let docs = std::fs::read_to_string(DOCS).unwrap_or_default();
        let (before, rest) = docs.split_once(BEGIN).unwrap_or_default();
        let (generated, after) = rest.split_once(END).unwrap_or_default();
        let rendered = format!("\n{}", render());
        if std::env::var_os("MACHINE_SNAPSHOT").is_some() {
            let updated = format!("{before}{BEGIN}{rendered}{END}{after}");
            std::fs::write(DOCS, updated).unwrap_or_else(|_| std::process::abort());
            return;
        }

        assert_eq!(
            generated, rendered,
            "rerun with MACHINE_SNAPSHOT=1 to regenerate {DOCS}"
        );
    }

    #[test]
    fn every_reason_is_documented() {
        let docs = std::fs::read_to_string(DOCS).unwrap_or_default();
        for row in TABLE {
            assert!(
                docs.contains(&format!("| `{}` |", row.reason)),
                "{} has no row in {DOCS}",
                row.reason
            );
        }
    }

    #[test]
    fn messages_are_bounded_and_carry_no_secret_markers() {
        let forbidden = [
            "BEGIN CERTIFICATE",
            "END CERTIFICATE",
            "PRIVATE KEY",
            "Bearer ",
            "-----",
        ];
        for row in TABLE {
            assert!(
                row.message.chars().count() <= MAX_STATUS_MESSAGE_LEN,
                "{} exceeds {MAX_STATUS_MESSAGE_LEN} chars",
                row.reason
            );
            for pattern in forbidden {
                assert!(!row.message.contains(pattern), "{} contains {pattern:?}", row.reason);
            }
        }
    }

    // -----------------------------------------------------------------------
    // Test Utilities
    // -----------------------------------------------------------------------

    /// The reference page that shows the lifecycle.
    const DOCS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/reference/crds.md");

    /// Opens the generated section of [`DOCS`].
    const BEGIN: &str = "<!-- BEGIN generated: grid_site lifecycle -->";

    /// Closes the generated section of [`DOCS`].
    const END: &str = "<!-- END generated: grid_site lifecycle -->";

    /// `TABLE` as a Markdown table, then `MERMAID`.
    fn render() -> String {
        let mut text = String::from("| From | On | When | To | Reason | Message |\n|---|---|---|---|---|---|\n");
        for row in TABLE {
            let states = row.states.join(", ");
            writeln!(
                text,
                "| {states} | `{}` | {} | {} | `{}` | {} |",
                row.event, row.guard, row.target, row.reason, row.message
            )
            .unwrap_or_else(|_| std::process::abort());
        }
        text.push_str("\n```mermaid\n");
        text.push_str(MERMAID);
        text.push_str("```\n");
        text
    }
}
