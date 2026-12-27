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
    use std::{
        collections::{BTreeMap, BTreeSet},
        fmt::Write as _,
    };

    use super::{Fact, MERMAID, TABLE, event, facts, step};
    use crate::{
        cli::Membership,
        controller::{grid_network, grid_site::site_phase_under},
        crd::grid_site::{
            EgressConfig, EgressTls, GridSite, GridSitePhase, GridSiteSignalsEndpoint, GridSiteSpec, GridSiteStatus,
        },
        resources::gateway_probe::GatewayProbeOutcome,
    };

    #[test]
    fn the_spec_equals_site_phase_under_over_every_input() {
        let mut realized = BTreeSet::new();
        for site in sites() {
            for membership in [Membership::Local, Membership::Swim] {
                let site_facts = facts(&site, membership);
                realized.insert(Fact::ALL.map(|fact| site_facts.has(fact)));
                for phase in PHASES {
                    for outcome in outcomes() {
                        let declared = membership == Membership::Local;
                        let (old_phase, old_reason, old_message) =
                            site_phase_under(&phase, &site, outcome.as_ref(), declared);
                        let next = step(&phase, event(&phase, outcome.as_ref()), site_facts)
                            .map(|transition| (transition.state, transition.reason.as_str(), transition.message));

                        assert_eq!(
                            next,
                            Some((old_phase, old_reason.as_str(), old_message.as_str())),
                            "{phase:?} {outcome:?} {membership:?} {site:?}"
                        );
                    }
                }
            }
        }

        assert_eq!(
            realized.len(),
            20,
            "every combination a site can hold: gossip_refused implies has_gateway and not declared"
        );
    }

    #[test]
    fn the_table_matches_its_snapshot() {
        let rendered = render();
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/src/controller/grid_site/lifecycle.snapshot.md"
        );
        if std::env::var_os("MACHINE_SNAPSHOT").is_some() {
            std::fs::write(path, &rendered).unwrap_or_else(|_| std::process::abort());
        }

        let committed = std::fs::read_to_string(path).unwrap_or_default();
        assert_eq!(
            rendered, committed,
            "rerun with MACHINE_SNAPSHOT=1 to accept the new table"
        );
    }

    // -----------------------------------------------------------------------
    // Test Utilities
    // -----------------------------------------------------------------------

    /// Every `GridSitePhase`.
    const PHASES: [GridSitePhase; 6] = [
        GridSitePhase::Pending,
        GridSitePhase::Discovered,
        GridSitePhase::Connecting,
        GridSitePhase::Active,
        GridSitePhase::Unreachable,
        GridSitePhase::Left,
    ];

    /// Every probe outcome, and none.
    fn outcomes() -> Vec<Option<GatewayProbeOutcome>> {
        use GatewayProbeOutcome as Outcome;

        let mut all: Vec<Option<Outcome>> = [
            Outcome::Verified,
            Outcome::AddressMissing,
            Outcome::ConnectTimeout,
            Outcome::HandshakeTimeout,
            Outcome::ConnectionFailed,
            Outcome::TrustMaterialMissing,
            Outcome::TrustMaterialInvalid,
            Outcome::TlsProtocolError,
            Outcome::UntrustedIssuer,
            Outcome::IdentityMismatch,
            Outcome::CertificateExpired,
            Outcome::CertificateNotYetValid,
            Outcome::PinMismatch,
            Outcome::AdvertisedCertificateMismatch,
            Outcome::PlaintextReachable,
            Outcome::PlaintextUnreachable,
        ]
        .into_iter()
        .map(Some)
        .collect();
        all.push(None);
        all
    }

    /// Sites spanning every fact: declared or discovered, gateway address, signals endpoint, edited.
    fn sites() -> Vec<GridSite> {
        let gateways = [
            None,
            Some(""),
            Some("203.0.113.7:8443"),
            Some("peer.example.com:443"),
            Some("127.0.0.1:443"),
        ];
        let signals = [None, Some("203.0.113.9:9091")];

        let mut all = Vec::new();
        for discovered in [false, true] {
            for gateway in gateways {
                for signal in signals {
                    for generation in [1, 2] {
                        all.push(site(discovered, gateway, signal, generation));
                    }
                }
            }
        }
        all
    }

    /// One site; `generation` other than 1 marks the spec edited since the status.
    fn site(discovered: bool, gateway: Option<&str>, signals: Option<&str>, generation: i64) -> GridSite {
        let mut site = GridSite::new(
            "test-site",
            GridSiteSpec {
                grid_network_ref: "test-net".to_owned(),
                gateway_endpoint: gateway.map(|address| EgressConfig {
                    address: address.to_owned(),
                    tls: EgressTls::default(),
                }),
                region: None,
                sovereignty_zone: None,
                zone: None,
                trust: None,
                signals_endpoint: signals.map(|address| GridSiteSignalsEndpoint {
                    address: Some(address.to_owned()),
                    server_name: None,
                }),
            },
        );
        site.metadata.generation = Some(generation);
        site.status = Some(GridSiteStatus {
            observed_generation: 1,
            ..Default::default()
        });
        if discovered {
            site.metadata.annotations = Some(BTreeMap::from([(
                grid_network::ANNOTATION_SITE_ID.to_owned(),
                "test-site".to_owned(),
            )]));
            site.metadata.labels = Some(BTreeMap::from([(
                grid_network::LABEL_AUTO_DISCOVERED.to_owned(),
                "true".to_owned(),
            )]));
        }
        site
    }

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
