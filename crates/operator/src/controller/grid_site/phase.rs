//! The `GridSite` phase rules: which phase a reconcile moves a site to, and why.
//!
//! ```text
//!   Pending --reconcile--> Discovered* --reconcile--> Connecting --probe--> Active
//!      |                                                  ^  ^                |
//!      +--reconcile (declared, both endpoints)------------+  +--probe--  Unreachable
//! ```
//!
//! `*` the `GridNetwork` controller writes `Discovered`. `step` holds every rule;
//! `facts` computes what the rules read from a site.

use machine::{Facts, step};

use super::{gossip_address_refused, is_declared, needs_probe};
use crate::{
    cli::Membership,
    crd::grid_site::{GridSite, GridSitePhase},
    resources::gateway_probe::GatewayProbeOutcome,
};

// ---------------------------------------------------------------------------
// Inputs
// ---------------------------------------------------------------------------

/// What a reconcile brings to the step.
#[derive(Clone, Debug)]
pub(super) enum Event {
    /// Reconciled without a probe.
    Reconcile,

    /// Reconciled and probed the gateway.
    Probe(GatewayProbeOutcome),
}

/// What the rules read from a site, computed before the step.
#[derive(Clone, Copy, Debug, Facts)]
pub(super) struct Facts {
    /// Whether the site skips discovery.
    pub(super) declaration: Declaration,

    /// Whether `spec.gatewayEndpoint.address` is set.
    pub(super) gateway: Gateway,

    /// Whether the site has a dialable signals endpoint.
    pub(super) signals: Signals,

    /// Whether the dial guard refuses a discovered site's gossiped address.
    pub(super) gossip: Gossip,

    /// Whether the spec changed since the status was written.
    pub(super) edit: Edit,
}

/// Whether a site skips discovery.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Declaration {
    /// A declared site under Local membership.
    Declared,

    /// Discovered, or under Swim membership.
    Undeclared,
}

/// Whether `spec.gatewayEndpoint.address` is set.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Gateway {
    /// Set and not blank.
    Known,

    /// Absent or blank.
    Unknown,
}

/// Whether a site has a dialable signals endpoint.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Signals {
    /// Declared or derived from the gateway endpoint, and dialable.
    Dialable,

    /// None, or not dialable.
    Undialable,
}

/// Whether the dial guard refuses a discovered site's gossiped address.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Gossip {
    /// A discovered stub whose gossiped address is not a dialable literal `IP:port`.
    Refused,

    /// Any other site.
    Accepted,
}

/// Whether the spec changed since the status was written.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Edit {
    /// `metadata.generation` differs from `status.observedGeneration`.
    Edited,

    /// The status describes the current spec.
    Unedited,
}

// ---------------------------------------------------------------------------
// Reasons
// ---------------------------------------------------------------------------

/// Why a site moved; [`code`](Reason::code) goes to `status.reason`, [`message`](Reason::message) to `status.message`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Reason {
    /// A declared site names both endpoints.
    EndpointsDeclared,

    /// A declared site names no gateway endpoint.
    GatewayUndeclared,

    /// A declared site has no dialable signals endpoint.
    SignalsAddressMissing,

    /// The site waits for SWIM.
    AwaitingDiscovery,

    /// The dial guard refuses the gossiped address.
    GossipedAddressRefused,

    /// A discovered site announced its gateway.
    GatewayAddressKnown,

    /// A discovered site has not announced its gateway.
    GatewayNotAnnounced,

    /// The site left.
    Left,

    /// The endpoint changed and no probe verified it.
    SpecUnverified,

    /// See [`GatewayProbeOutcome::Verified`].
    TlsVerified,

    /// See [`GatewayProbeOutcome::AdvertisedCertificateMismatch`]; recorded, not acted on.
    AdvertisedCertMismatch,

    /// See [`GatewayProbeOutcome::AddressMissing`].
    NoGatewayAddress,

    /// See [`GatewayProbeOutcome::ConnectTimeout`].
    ConnectTimeout,

    /// See [`GatewayProbeOutcome::ConnectionFailed`].
    ConnectionFailed,

    /// See [`GatewayProbeOutcome::PlaintextUnreachable`].
    PlaintextUnreachable,

    /// See [`GatewayProbeOutcome::PlaintextReachable`].
    IdentityVerificationRequired,

    /// See [`GatewayProbeOutcome::HandshakeTimeout`].
    HandshakeTimeout,

    /// See [`GatewayProbeOutcome::TrustMaterialMissing`].
    TrustMaterialMissing,

    /// See [`GatewayProbeOutcome::TrustMaterialInvalid`].
    TrustMaterialInvalid,

    /// See [`GatewayProbeOutcome::TlsProtocolError`].
    TlsProtocolError,

    /// See [`GatewayProbeOutcome::UntrustedIssuer`].
    UntrustedIssuer,

    /// See [`GatewayProbeOutcome::IdentityMismatch`].
    IdentityMismatch,

    /// See [`GatewayProbeOutcome::CertificateExpired`].
    CertificateExpired,

    /// See [`GatewayProbeOutcome::CertificateNotYetValid`].
    CertificateNotYetValid,

    /// See [`GatewayProbeOutcome::PinMismatch`].
    PinMismatch,
}

impl Reason {
    /// The machine-readable code, stable across releases.
    pub(super) const fn code(self) -> &'static str {
        match self {
            Self::EndpointsDeclared => "EndpointsDeclared",
            Self::GatewayUndeclared | Self::GatewayNotAnnounced | Self::NoGatewayAddress => "GatewayAddressMissing",
            Self::SignalsAddressMissing => "SignalsAddressMissing",
            Self::AwaitingDiscovery => "AwaitingDiscovery",
            Self::GossipedAddressRefused => "GossipedAddressRefused",
            Self::GatewayAddressKnown => "GatewayAddressKnown",
            Self::Left => "Left",
            Self::SpecUnverified => "SpecUnverified",
            Self::TlsVerified => "TlsVerified",
            Self::AdvertisedCertMismatch => "AdvertisedCertMismatch",
            Self::ConnectTimeout => "ConnectTimeout",
            Self::ConnectionFailed => "ConnectionFailed",
            Self::PlaintextUnreachable => "PlaintextUnreachable",
            Self::IdentityVerificationRequired => "IdentityVerificationRequired",
            Self::HandshakeTimeout => "HandshakeTimeout",
            Self::TrustMaterialMissing => "TrustMaterialMissing",
            Self::TrustMaterialInvalid => "TrustMaterialInvalid",
            Self::TlsProtocolError => "TlsProtocolError",
            Self::UntrustedIssuer => "UntrustedIssuer",
            Self::IdentityMismatch => "IdentityMismatch",
            Self::CertificateExpired => "CertificateExpired",
            Self::CertificateNotYetValid => "CertificateNotYetValid",
            Self::PinMismatch => "PinMismatch",
        }
    }

    /// What an operator reads.
    pub(super) const fn message(self) -> &'static str {
        match self {
            Self::EndpointsDeclared => {
                "gateway and signals endpoints declared; awaiting control-plane trust verification"
            },
            Self::GatewayUndeclared => "no gateway endpoint declared; set spec.gatewayEndpoint.address",
            Self::SignalsAddressMissing => {
                "no dialable signals endpoint; set spec.signalsEndpoint or a dialable spec.gatewayEndpoint.address"
            },
            Self::AwaitingDiscovery => "site record created; waiting for SWIM discovery to advance to Discovered",
            Self::GossipedAddressRefused => {
                "gossiped address is not a dialable literal IP:port; set spec.gatewayEndpoint.address"
            },
            Self::GatewayAddressKnown => "gateway address present; awaiting control-plane trust verification",
            Self::GatewayNotAnnounced => "gateway address not yet available; cannot advance to Connecting",
            Self::Left => "site has left the grid",
            Self::SpecUnverified => "gateway endpoint changed and no probe has verified it",
            Self::TlsVerified => "TLS handshake verified: chain, identity, and pin valid",
            Self::AdvertisedCertMismatch => {
                "SWIM-advertised certificate does not match any configured pin; live leaf verified"
            },
            Self::NoGatewayAddress => "no gateway address configured",
            Self::ConnectTimeout => "TCP connect timed out",
            Self::ConnectionFailed => "TCP connection failed",
            Self::PlaintextUnreachable => "TCP probe failed",
            Self::IdentityVerificationRequired => "TCP endpoint is reachable but did not provide identity-verified TLS",
            Self::HandshakeTimeout => "TLS handshake timed out",
            Self::TrustMaterialMissing => "required trust material not available",
            Self::TrustMaterialInvalid => "trust material is structurally invalid",
            Self::TlsProtocolError => "TLS handshake failed at protocol level",
            Self::UntrustedIssuer => "server cert does not chain to Grid CA",
            Self::IdentityMismatch => "server cert SAN does not match serverName",
            Self::CertificateExpired => "server certificate has expired",
            Self::CertificateNotYetValid => "server certificate is not yet valid",
            Self::PinMismatch => "server cert fingerprint does not match any configured pin",
        }
    }
}

// ---------------------------------------------------------------------------
// Rules
// ---------------------------------------------------------------------------

use Declaration::{Declared, Undeclared};
use Edit::{Edited, Unedited};
use Event::{Probe, Reconcile};
use Gateway::{Known, Unknown};
use GatewayProbeOutcome::{
    AddressMissing, AdvertisedCertificateMismatch, CertificateExpired, CertificateNotYetValid, ConnectTimeout,
    ConnectionFailed, HandshakeTimeout, IdentityMismatch, PinMismatch, PlaintextReachable, PlaintextUnreachable,
    TlsProtocolError, TrustMaterialInvalid, TrustMaterialMissing, UntrustedIssuer, Verified,
};
use Gossip::{Accepted, Refused};
use GridSitePhase::{Active, Connecting, Discovered, Left, Pending, Unreachable};
use Signals::{Dialable, Undialable};

/// The phase `event` moves a site in `phase` to, given `facts`, and why; `None` when `phase` does not take `event`.
#[step]
pub(super) fn step(phase: &GridSitePhase, event: Event, facts: Facts) -> Option<(GridSitePhase, Reason)> {
    match phase {
        Pending => match (event, facts) {
            (
                Reconcile,
                Facts {
                    declaration: Declared,
                    gateway: Known,
                    signals: Dialable,
                    ..
                },
            ) => Some((Connecting, Reason::EndpointsDeclared)),
            (
                Reconcile,
                Facts {
                    declaration: Declared,
                    gateway: Unknown,
                    ..
                },
            ) => Some((Pending, Reason::GatewayUndeclared)),
            (
                Reconcile,
                Facts {
                    declaration: Declared, ..
                },
            ) => Some((Pending, Reason::SignalsAddressMissing)),
            (Reconcile, _) => Some((Pending, Reason::AwaitingDiscovery)),
            (Probe(_), _) => None,
        },

        Discovered => match (event, facts) {
            (Reconcile, Facts { gossip: Refused, .. }) => Some((Discovered, Reason::GossipedAddressRefused)),
            (Reconcile, Facts { gateway: Known, .. }) => Some((Connecting, Reason::GatewayAddressKnown)),
            (Reconcile, _) => Some((Discovered, Reason::GatewayNotAnnounced)),
            (Probe(_), _) => None,
        },

        Connecting => match (event, facts) {
            (Reconcile, _) => None,
            (Probe(_), Facts { gossip: Refused, .. }) => Some((Discovered, Reason::GossipedAddressRefused)),
            (Probe(Verified), _) => Some((Active, Reason::TlsVerified)),
            (Probe(AdvertisedCertificateMismatch), _) => Some((Active, Reason::AdvertisedCertMismatch)),
            (Probe(AddressMissing), _) => Some((Connecting, Reason::NoGatewayAddress)),
            (Probe(ConnectTimeout), _) => Some((Connecting, Reason::ConnectTimeout)),
            (Probe(ConnectionFailed), _) => Some((Connecting, Reason::ConnectionFailed)),
            (Probe(PlaintextUnreachable), _) => Some((Connecting, Reason::PlaintextUnreachable)),
            (Probe(PlaintextReachable), _) => Some((Connecting, Reason::IdentityVerificationRequired)),
            (Probe(HandshakeTimeout), _) => Some((Connecting, Reason::HandshakeTimeout)),
            (Probe(TrustMaterialMissing), _) => Some((Connecting, Reason::TrustMaterialMissing)),
            (Probe(TrustMaterialInvalid), _) => Some((Connecting, Reason::TrustMaterialInvalid)),
            (Probe(TlsProtocolError), _) => Some((Connecting, Reason::TlsProtocolError)),
            (Probe(UntrustedIssuer), _) => Some((Connecting, Reason::UntrustedIssuer)),
            (Probe(IdentityMismatch), _) => Some((Connecting, Reason::IdentityMismatch)),
            (Probe(CertificateExpired), _) => Some((Connecting, Reason::CertificateExpired)),
            (Probe(CertificateNotYetValid), _) => Some((Connecting, Reason::CertificateNotYetValid)),
            (Probe(PinMismatch), _) => Some((Connecting, Reason::PinMismatch)),
        },

        Active | Unreachable => match (event, facts) {
            (Reconcile, _) => None,
            (Probe(_), Facts { gossip: Refused, .. }) => Some((Discovered, Reason::GossipedAddressRefused)),
            (Probe(Verified), _) => Some((Active, Reason::TlsVerified)),
            (Probe(AdvertisedCertificateMismatch), _) => Some((Active, Reason::AdvertisedCertMismatch)),
            // Unreachable keeps a verified spec routable, so an unverified edit cannot hold it.
            (
                Probe(AddressMissing | ConnectTimeout | ConnectionFailed | PlaintextUnreachable),
                Facts { edit: Edited, .. },
            ) => Some((Connecting, Reason::SpecUnverified)),
            (Probe(AddressMissing), _) => Some((Unreachable, Reason::NoGatewayAddress)),
            (Probe(ConnectTimeout), _) => Some((Unreachable, Reason::ConnectTimeout)),
            (Probe(ConnectionFailed), _) => Some((Unreachable, Reason::ConnectionFailed)),
            (Probe(PlaintextUnreachable), _) => Some((Unreachable, Reason::PlaintextUnreachable)),
            (Probe(PlaintextReachable), _) => Some((Connecting, Reason::IdentityVerificationRequired)),
            (Probe(HandshakeTimeout), _) => Some((Connecting, Reason::HandshakeTimeout)),
            (Probe(TrustMaterialMissing), _) => Some((Connecting, Reason::TrustMaterialMissing)),
            (Probe(TrustMaterialInvalid), _) => Some((Connecting, Reason::TrustMaterialInvalid)),
            (Probe(TlsProtocolError), _) => Some((Connecting, Reason::TlsProtocolError)),
            (Probe(UntrustedIssuer), _) => Some((Connecting, Reason::UntrustedIssuer)),
            (Probe(IdentityMismatch), _) => Some((Connecting, Reason::IdentityMismatch)),
            (Probe(CertificateExpired), _) => Some((Connecting, Reason::CertificateExpired)),
            (Probe(CertificateNotYetValid), _) => Some((Connecting, Reason::CertificateNotYetValid)),
            (Probe(PinMismatch), _) => Some((Connecting, Reason::PinMismatch)),
        },

        Left => match event {
            Reconcile => Some((Left, Reason::Left)),
            Probe(_) => None,
        },
    }
}

// ---------------------------------------------------------------------------
// Inputs from a site
// ---------------------------------------------------------------------------

/// The facts the rules read from `site` under `membership`.
pub(super) fn facts(site: &GridSite, membership: Membership) -> Facts {
    let declared = membership == Membership::Local && is_declared(site);
    let has_gateway = site
        .spec
        .gateway_endpoint
        .as_ref()
        .is_some_and(|endpoint| !endpoint.address.trim().is_empty());
    let edited = site
        .status
        .as_ref()
        .is_some_and(|status| status.observed_generation != site.metadata.generation.unwrap_or(0));

    Facts {
        declaration: if declared { Declared } else { Undeclared },
        gateway: if has_gateway { Known } else { Unknown },
        signals: if site.signals_endpoint(None).is_some() {
            Dialable
        } else {
            Undialable
        },
        gossip: if gossip_address_refused(site) {
            Refused
        } else {
            Accepted
        },
        edit: if edited { Edited } else { Unedited },
    }
}

/// The event for a reconcile of a site in `phase`.
///
/// A probed phase takes the probe's `outcome`; none means no address to probe.
pub(super) fn event(phase: &GridSitePhase, outcome: Option<&GatewayProbeOutcome>) -> Event {
    if !needs_probe(phase) {
        return Reconcile;
    }

    Probe(outcome.cloned().unwrap_or(AddressMissing))
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use super::{Declaration, Edit, Event, Facts, Gateway, Gossip, MERMAID, Signals, event, step, table};
    use crate::{
        controller::grid_site::needs_probe,
        crd::grid_site::GridSitePhase,
        resources::gateway_probe::{GatewayProbeOutcome, MAX_STATUS_MESSAGE_LEN},
    };

    #[test]
    fn a_phase_needs_a_probe_exactly_when_the_step_takes_one() {
        for phase in PHASES {
            let probe = step(&phase, Event::Probe(GatewayProbeOutcome::Verified), PLAIN);
            let reconcile = step(&phase, Event::Reconcile, PLAIN);

            assert_eq!(probe.is_some(), needs_probe(&phase), "{phase:?} takes a probe");
            assert_eq!(reconcile.is_some(), !needs_probe(&phase), "{phase:?} takes a reconcile");
            assert!(step(&phase, event(&phase, None), PLAIN).is_some(), "{phase:?}");
        }
    }

    #[test]
    fn a_verified_gateway_is_active() {
        for (outcome, code) in [
            (GatewayProbeOutcome::Verified, "TlsVerified"),
            (
                GatewayProbeOutcome::AdvertisedCertificateMismatch,
                "AdvertisedCertMismatch",
            ),
        ] {
            for phase in PROBED {
                assert_eq!(
                    probed(&phase, &outcome),
                    (GridSitePhase::Active, code),
                    "{phase:?}, {outcome:?}"
                );
            }
        }
    }

    #[test]
    fn a_gateway_that_does_not_answer_is_unreachable_once_verified() {
        for (outcome, code) in [
            (GatewayProbeOutcome::AddressMissing, "GatewayAddressMissing"),
            (GatewayProbeOutcome::ConnectTimeout, "ConnectTimeout"),
            (GatewayProbeOutcome::ConnectionFailed, "ConnectionFailed"),
            (GatewayProbeOutcome::PlaintextUnreachable, "PlaintextUnreachable"),
        ] {
            for (phase, next) in [
                (GridSitePhase::Connecting, GridSitePhase::Connecting),
                (GridSitePhase::Active, GridSitePhase::Unreachable),
                (GridSitePhase::Unreachable, GridSitePhase::Unreachable),
            ] {
                assert_eq!(probed(&phase, &outcome), (next, code), "{phase:?}, {outcome:?}");
            }
        }
    }

    #[test]
    fn a_gateway_that_fails_verification_is_connecting() {
        for (outcome, code) in [
            (GatewayProbeOutcome::PlaintextReachable, "IdentityVerificationRequired"),
            (GatewayProbeOutcome::HandshakeTimeout, "HandshakeTimeout"),
            (GatewayProbeOutcome::TrustMaterialMissing, "TrustMaterialMissing"),
            (GatewayProbeOutcome::TrustMaterialInvalid, "TrustMaterialInvalid"),
            (GatewayProbeOutcome::TlsProtocolError, "TlsProtocolError"),
            (GatewayProbeOutcome::UntrustedIssuer, "UntrustedIssuer"),
            (GatewayProbeOutcome::IdentityMismatch, "IdentityMismatch"),
            (GatewayProbeOutcome::CertificateExpired, "CertificateExpired"),
            (GatewayProbeOutcome::CertificateNotYetValid, "CertificateNotYetValid"),
            (GatewayProbeOutcome::PinMismatch, "PinMismatch"),
        ] {
            for phase in PROBED {
                assert_eq!(
                    probed(&phase, &outcome),
                    (GridSitePhase::Connecting, code),
                    "{phase:?}, {outcome:?}"
                );
            }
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
        for row in table() {
            let code = row.reason.code();
            assert!(docs.contains(&format!("| `{code}` |")), "{code} has no row in {DOCS}");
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
        for row in table() {
            let reason = row.reason;
            let message = reason.message();
            assert!(
                message.chars().count() <= MAX_STATUS_MESSAGE_LEN,
                "{reason:?} exceeds {MAX_STATUS_MESSAGE_LEN} chars"
            );
            for pattern in forbidden {
                assert!(!message.contains(pattern), "{reason:?} contains {pattern:?}");
            }
        }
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

    /// The phases that take a probe.
    const PROBED: [GridSitePhase; 3] = [
        GridSitePhase::Connecting,
        GridSitePhase::Active,
        GridSitePhase::Unreachable,
    ];

    /// An unedited site with nothing declared.
    const PLAIN: Facts = Facts {
        declaration: Declaration::Undeclared,
        gateway: Gateway::Unknown,
        signals: Signals::Undialable,
        gossip: Gossip::Accepted,
        edit: Edit::Unedited,
    };

    /// Where `outcome` moves a site in `phase`, with the reason's code.
    fn probed(phase: &GridSitePhase, outcome: &GatewayProbeOutcome) -> (GridSitePhase, &'static str) {
        let (next, reason) = step(phase, event(phase, Some(outcome)), PLAIN).unwrap_or_else(|| std::process::abort());
        (next, reason.code())
    }

    /// The reference page that shows the lifecycle.
    const DOCS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/reference/crds.md");

    /// Opens the generated section of [`DOCS`].
    const BEGIN: &str = "<!-- BEGIN generated: grid_site lifecycle -->";

    /// Closes the generated section of [`DOCS`].
    const END: &str = "<!-- END generated: grid_site lifecycle -->";

    /// The rule table as Markdown, then the Mermaid diagram.
    fn render() -> String {
        let mut text = String::from("| From | On | When | To | Reason | Message |\n|---|---|---|---|---|---|\n");
        for row in table() {
            writeln!(
                text,
                "| {} | `{}` | {} | {} | `{}` | {} |",
                row.from.join(", "),
                row.on,
                row.when,
                row.to,
                row.reason.code(),
                row.reason.message()
            )
            .unwrap_or_else(|_| std::process::abort());
        }
        text.push_str("\n```mermaid\n");
        text.push_str(MERMAID);
        text.push_str("```\n");
        text
    }
}
