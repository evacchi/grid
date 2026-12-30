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

use machine::{Facts, Reason, step};

use super::{gossip_address_refused, is_declared, needs_probe};
use crate::{
    cli::Membership,
    crd::grid_site::{
        GridSite,
        GridSitePhase::{self, Active, Connecting, Discovered, Left, Pending, Unreachable},
    },
    resources::gateway_probe::GatewayProbeOutcome::{
        self, AddressMissing, AdvertisedCertificateMismatch, CertificateExpired, CertificateNotYetValid,
        ConnectTimeout, ConnectionFailed, HandshakeTimeout, IdentityMismatch, PinMismatch, PlaintextReachable,
        PlaintextUnreachable, TlsProtocolError, TrustMaterialInvalid, TrustMaterialMissing, UntrustedIssuer, Verified,
    },
};

// ---------------------------------------------------------------------------
// Inputs
// ---------------------------------------------------------------------------

/// What a reconcile brings to the step.
#[derive(Clone, Copy, Debug)]
pub(super) enum Event<'outcome> {
    /// Reconciled without a probe.
    Reconcile,

    /// Reconciled and probed the gateway.
    Probe(&'outcome GatewayProbeOutcome),
}

use Event::{Probe, Reconcile};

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

use Declaration::Declared;
use Edit::Edited;
use Gateway::{Known, Unknown};
use Gossip::Refused;
use Signals::Dialable;

// ---------------------------------------------------------------------------
// Reasons
// ---------------------------------------------------------------------------

/// Why a site moved; `code` goes to `status.reason`, `message` to `status.message`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Reason)]
pub(super) enum Reason {
    /// A declared site names both endpoints.
    #[reason(message = "gateway and signals endpoints declared; awaiting control-plane trust verification")]
    EndpointsDeclared,

    /// A declared site names no gateway endpoint.
    #[reason(
        code = "GatewayAddressMissing",
        message = "no gateway endpoint declared; set spec.gatewayEndpoint.address"
    )]
    GatewayUndeclared,

    /// A declared site has no dialable signals endpoint.
    #[reason(
        message = "no dialable signals endpoint; set spec.signalsEndpoint or a dialable spec.gatewayEndpoint.address"
    )]
    SignalsAddressMissing,

    /// The site waits for SWIM.
    #[reason(message = "site record created; waiting for SWIM discovery to advance to Discovered")]
    AwaitingDiscovery,

    /// The dial guard refuses the gossiped address.
    #[reason(message = "gossiped address is not a dialable literal IP:port; set spec.gatewayEndpoint.address")]
    GossipedAddressRefused,

    /// A discovered site announced its gateway.
    #[reason(message = "gateway address present; awaiting control-plane trust verification")]
    GatewayAddressKnown,

    /// A discovered site has not announced its gateway.
    #[reason(
        code = "GatewayAddressMissing",
        message = "gateway address not yet available; cannot advance to Connecting"
    )]
    GatewayNotAnnounced,

    /// The site left.
    #[reason(message = "site has left the grid")]
    Left,

    /// The endpoint changed and no probe verified it.
    #[reason(message = "gateway endpoint changed and no probe has verified it")]
    SpecUnverified,

    /// See [`GatewayProbeOutcome::Verified`].
    #[reason(message = "TLS handshake verified: chain, identity, and pin valid")]
    TlsVerified,

    /// See [`GatewayProbeOutcome::AdvertisedCertificateMismatch`]; recorded, not acted on.
    #[reason(message = "SWIM-advertised certificate does not match any configured pin; live leaf verified")]
    AdvertisedCertMismatch,

    /// See [`GatewayProbeOutcome::AddressMissing`].
    #[reason(code = "GatewayAddressMissing", message = "no gateway address configured")]
    NoGatewayAddress,

    /// See [`GatewayProbeOutcome::ConnectTimeout`].
    #[reason(message = "TCP connect timed out")]
    ConnectTimeout,

    /// See [`GatewayProbeOutcome::ConnectionFailed`].
    #[reason(message = "TCP connection failed")]
    ConnectionFailed,

    /// See [`GatewayProbeOutcome::PlaintextUnreachable`].
    #[reason(message = "TCP probe failed")]
    PlaintextUnreachable,

    /// See [`GatewayProbeOutcome::PlaintextReachable`].
    #[reason(message = "TCP endpoint is reachable but did not provide identity-verified TLS")]
    IdentityVerificationRequired,

    /// See [`GatewayProbeOutcome::HandshakeTimeout`].
    #[reason(message = "TLS handshake timed out")]
    HandshakeTimeout,

    /// See [`GatewayProbeOutcome::TrustMaterialMissing`].
    #[reason(message = "required trust material not available")]
    TrustMaterialMissing,

    /// See [`GatewayProbeOutcome::TrustMaterialInvalid`].
    #[reason(message = "trust material is structurally invalid")]
    TrustMaterialInvalid,

    /// See [`GatewayProbeOutcome::TlsProtocolError`].
    #[reason(message = "TLS handshake failed at protocol level")]
    TlsProtocolError,

    /// See [`GatewayProbeOutcome::UntrustedIssuer`].
    #[reason(message = "server cert does not chain to Grid CA")]
    UntrustedIssuer,

    /// See [`GatewayProbeOutcome::IdentityMismatch`].
    #[reason(message = "server cert SAN does not match serverName")]
    IdentityMismatch,

    /// See [`GatewayProbeOutcome::CertificateExpired`].
    #[reason(message = "server certificate has expired")]
    CertificateExpired,

    /// See [`GatewayProbeOutcome::CertificateNotYetValid`].
    #[reason(message = "server certificate is not yet valid")]
    CertificateNotYetValid,

    /// See [`GatewayProbeOutcome::PinMismatch`].
    #[reason(message = "server cert fingerprint does not match any configured pin")]
    PinMismatch,
}

/// The reason a probe outcome gives when a rule names none.
trait Reasoned {
    /// This outcome's reason.
    fn reason(&self) -> Reason;
}

impl Reasoned for GatewayProbeOutcome {
    fn reason(&self) -> Reason {
        match self {
            Verified => Reason::TlsVerified,
            AdvertisedCertificateMismatch => Reason::AdvertisedCertMismatch,
            AddressMissing => Reason::NoGatewayAddress,
            ConnectTimeout => Reason::ConnectTimeout,
            ConnectionFailed => Reason::ConnectionFailed,
            PlaintextUnreachable => Reason::PlaintextUnreachable,
            PlaintextReachable => Reason::IdentityVerificationRequired,
            HandshakeTimeout => Reason::HandshakeTimeout,
            TrustMaterialMissing => Reason::TrustMaterialMissing,
            TrustMaterialInvalid => Reason::TrustMaterialInvalid,
            TlsProtocolError => Reason::TlsProtocolError,
            UntrustedIssuer => Reason::UntrustedIssuer,
            IdentityMismatch => Reason::IdentityMismatch,
            CertificateExpired => Reason::CertificateExpired,
            CertificateNotYetValid => Reason::CertificateNotYetValid,
            PinMismatch => Reason::PinMismatch,
        }
    }
}

// ---------------------------------------------------------------------------
// Rules
// ---------------------------------------------------------------------------

/// The phase `event` moves a site in `phase` to, given `facts`; `None` when `phase` does not take `event`.
#[step]
pub(super) fn step(phase: &GridSitePhase, event: Event<'_>, facts: Facts) -> Option<Transition<GridSitePhase, Reason>> {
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
            ) => to(Connecting, Reason::EndpointsDeclared),
            (
                Reconcile,
                Facts {
                    declaration: Declared,
                    gateway: Unknown,
                    ..
                },
            ) => to(Pending, Reason::GatewayUndeclared),
            (
                Reconcile,
                Facts {
                    declaration: Declared, ..
                },
            ) => to(Pending, Reason::SignalsAddressMissing),
            (Reconcile, _) => to(Pending, Reason::AwaitingDiscovery),
            (Probe(_), _) => reject(),
        },

        Discovered => match (event, facts) {
            (Reconcile, Facts { gossip: Refused, .. }) => to(Discovered, Reason::GossipedAddressRefused),
            (Reconcile, Facts { gateway: Known, .. }) => to(Connecting, Reason::GatewayAddressKnown),
            (Reconcile, _) => to(Discovered, Reason::GatewayNotAnnounced),
            (Probe(_), _) => reject(),
        },

        Connecting => match (event, facts) {
            (Reconcile, _) => reject(),
            (Probe(_), Facts { gossip: Refused, .. }) => to(Discovered, Reason::GossipedAddressRefused),
            (Probe(outcome @ (Verified | AdvertisedCertificateMismatch)), _) => to(Active, outcome.reason()),
            (
                Probe(
                    outcome @ (AddressMissing
                    | ConnectTimeout
                    | ConnectionFailed
                    | PlaintextUnreachable
                    | PlaintextReachable
                    | HandshakeTimeout
                    | TrustMaterialMissing
                    | TrustMaterialInvalid
                    | TlsProtocolError
                    | UntrustedIssuer
                    | IdentityMismatch
                    | CertificateExpired
                    | CertificateNotYetValid
                    | PinMismatch),
                ),
                _,
            ) => to(Connecting, outcome.reason()),
        },

        Active | Unreachable => match (event, facts) {
            (Reconcile, _) => reject(),
            (Probe(_), Facts { gossip: Refused, .. }) => to(Discovered, Reason::GossipedAddressRefused),
            (Probe(outcome @ (Verified | AdvertisedCertificateMismatch)), _) => to(Active, outcome.reason()),
            // Unreachable keeps a verified spec routable, so an unverified edit cannot hold it.
            (
                Probe(AddressMissing | ConnectTimeout | ConnectionFailed | PlaintextUnreachable),
                Facts { edit: Edited, .. },
            ) => to(Connecting, Reason::SpecUnverified),
            (Probe(outcome @ (AddressMissing | ConnectTimeout | ConnectionFailed | PlaintextUnreachable)), _) => {
                to(Unreachable, outcome.reason())
            },
            (
                Probe(
                    outcome @ (PlaintextReachable
                    | HandshakeTimeout
                    | TrustMaterialMissing
                    | TrustMaterialInvalid
                    | TlsProtocolError
                    | UntrustedIssuer
                    | IdentityMismatch
                    | CertificateExpired
                    | CertificateNotYetValid
                    | PinMismatch),
                ),
                _,
            ) => to(Connecting, outcome.reason()),
        },

        Left => match event {
            Reconcile => to(Left, Reason::Left),
            Probe(_) => reject(),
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
        declaration: if declared { Declared } else { Declaration::Undeclared },
        gateway: if has_gateway { Known } else { Unknown },
        signals: if site.signals_endpoint(None).is_some() {
            Dialable
        } else {
            Signals::Undialable
        },
        gossip: if gossip_address_refused(site) {
            Refused
        } else {
            Gossip::Accepted
        },
        edit: if edited { Edited } else { Edit::Unedited },
    }
}

/// The event for a reconcile of a site in `phase`.
///
/// A probed phase takes the probe's `outcome`; none means no address to probe.
pub(super) fn event<'outcome>(
    phase: &GridSitePhase,
    outcome: Option<&'outcome GatewayProbeOutcome>,
) -> Event<'outcome> {
    if !needs_probe(phase) {
        return Reconcile;
    }

    Probe(outcome.unwrap_or(&AddressMissing))
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use super::{MERMAID, event, step, table};
    use crate::{
        controller::grid_site::needs_probe,
        crd::grid_site::GridSitePhase,
        resources::gateway_probe::{GatewayProbeOutcome, MAX_STATUS_MESSAGE_LEN},
    };

    #[test]
    fn a_phase_needs_a_probe_exactly_when_the_step_takes_one() {
        let facts = super::Facts {
            declaration: super::Declaration::Undeclared,
            gateway: super::Gateway::Unknown,
            signals: super::Signals::Undialable,
            gossip: super::Gossip::Accepted,
            edit: super::Edit::Unedited,
        };
        for phase in PHASES {
            let probe = step(&phase, super::Event::Probe(&GatewayProbeOutcome::Verified), facts);
            let reconcile = step(&phase, super::Event::Reconcile, facts);

            assert_eq!(probe.is_some(), needs_probe(&phase), "{phase:?} takes a probe");
            assert_eq!(reconcile.is_some(), !needs_probe(&phase), "{phase:?} takes a reconcile");
            assert!(step(&phase, event(&phase, None), facts).is_some(), "{phase:?}");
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
            let message = row.reason.message();
            assert!(
                message.chars().count() <= MAX_STATUS_MESSAGE_LEN,
                "{:?} exceeds {MAX_STATUS_MESSAGE_LEN} chars",
                row.reason
            );
            for pattern in forbidden {
                assert!(!message.contains(pattern), "{:?} contains {pattern:?}", row.reason);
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
