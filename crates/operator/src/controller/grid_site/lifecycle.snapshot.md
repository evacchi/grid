| From | On | When | To | Reason | Message |
|---|---|---|---|---|---|
| Pending | `reconcile` | declared and has_gateway and has_signals | Connecting | `EndpointsDeclared` | gateway and signals endpoints declared; awaiting control-plane trust verification |
| Pending | `reconcile` | declared and not has_gateway | Pending | `GatewayAddressMissing` | no gateway endpoint declared; set spec.gatewayEndpoint.address |
| Pending | `reconcile` | declared | Pending | `SignalsAddressMissing` | no dialable signals endpoint; set spec.signalsEndpoint or a dialable spec.gatewayEndpoint.address |
| Pending | `reconcile` | otherwise | Pending | `AwaitingDiscovery` | site record created; waiting for SWIM discovery to advance to Discovered |
| Discovered | `reconcile` | gossip_refused | Discovered | `GossipedAddressRefused` | gossiped address is not a dialable literal IP:port; set spec.gatewayEndpoint.address |
| Discovered | `reconcile` | has_gateway | Connecting | `GatewayAddressKnown` | gateway address present; awaiting control-plane trust verification |
| Discovered | `reconcile` | otherwise | Discovered | `GatewayAddressMissing` | gateway address not yet available; cannot advance to Connecting |
| Connecting, Active, Unreachable | `Trusted` | gossip_refused | Discovered | `GossipedAddressRefused` | gossiped address is not a dialable literal IP:port; set spec.gatewayEndpoint.address |
| Connecting, Active, Unreachable | `Verified` | otherwise | Active | `TlsVerified` | TLS handshake verified: chain, identity, and pin valid |
| Connecting, Active, Unreachable | `AdvertisedCertificateMismatch` | otherwise | Active | `AdvertisedCertMismatch` | SWIM-advertised certificate does not match any configured pin; live leaf verified |
| Connecting, Active, Unreachable | `Unreached` | gossip_refused | Discovered | `GossipedAddressRefused` | gossiped address is not a dialable literal IP:port; set spec.gatewayEndpoint.address |
| Connecting | `AddressMissing` | otherwise | Connecting | `GatewayAddressMissing` | no gateway address configured |
| Connecting | `ConnectTimeout` | otherwise | Connecting | `ConnectTimeout` | TCP connect timed out |
| Connecting | `ConnectionFailed` | otherwise | Connecting | `ConnectionFailed` | TCP connection failed |
| Connecting | `PlaintextUnreachable` | otherwise | Connecting | `PlaintextUnreachable` | TCP probe failed |
| Connecting, Active, Unreachable | `Untrusted` | gossip_refused | Discovered | `GossipedAddressRefused` | gossiped address is not a dialable literal IP:port; set spec.gatewayEndpoint.address |
| Connecting, Active, Unreachable | `PlaintextReachable` | otherwise | Connecting | `IdentityVerificationRequired` | TCP endpoint is reachable but did not provide identity-verified TLS |
| Connecting, Active, Unreachable | `HandshakeTimeout` | otherwise | Connecting | `HandshakeTimeout` | TLS handshake timed out |
| Connecting, Active, Unreachable | `TrustMaterialMissing` | otherwise | Connecting | `TrustMaterialMissing` | required trust material not available |
| Connecting, Active, Unreachable | `TrustMaterialInvalid` | otherwise | Connecting | `TrustMaterialInvalid` | trust material is structurally invalid |
| Connecting, Active, Unreachable | `TlsProtocolError` | otherwise | Connecting | `TlsProtocolError` | TLS handshake failed at protocol level |
| Connecting, Active, Unreachable | `UntrustedIssuer` | otherwise | Connecting | `UntrustedIssuer` | server cert does not chain to Grid CA |
| Connecting, Active, Unreachable | `IdentityMismatch` | otherwise | Connecting | `IdentityMismatch` | server cert SAN does not match serverName |
| Connecting, Active, Unreachable | `CertificateExpired` | otherwise | Connecting | `CertificateExpired` | server certificate has expired |
| Connecting, Active, Unreachable | `CertificateNotYetValid` | otherwise | Connecting | `CertificateNotYetValid` | server certificate is not yet valid |
| Connecting, Active, Unreachable | `PinMismatch` | otherwise | Connecting | `PinMismatch` | server cert fingerprint does not match any configured pin |
| Active, Unreachable | `Unreached` | edited | Connecting | `SpecUnverified` | gateway endpoint changed and no probe has verified it |
| Active, Unreachable | `AddressMissing` | otherwise | Unreachable | `GatewayAddressMissing` | no gateway address configured |
| Active, Unreachable | `ConnectTimeout` | otherwise | Unreachable | `ConnectTimeout` | TCP connect timed out |
| Active, Unreachable | `ConnectionFailed` | otherwise | Unreachable | `ConnectionFailed` | TCP connection failed |
| Active, Unreachable | `PlaintextUnreachable` | otherwise | Unreachable | `PlaintextUnreachable` | TCP probe failed |
| Left | `reconcile` | otherwise | Left | `Left` | site has left the grid |

```mermaid
stateDiagram-v2
    Pending --> Connecting: reconcile when declared and has_gateway and has_signals
    Pending --> Pending: reconcile when declared and not has_gateway
    Pending --> Pending: reconcile when declared
    Pending --> Pending: reconcile
    Discovered --> Discovered: reconcile when gossip_refused
    Discovered --> Connecting: reconcile when has_gateway
    Discovered --> Discovered: reconcile
    Connecting --> Discovered: Trusted when gossip_refused
    Connecting --> Active: Trusted
    Connecting --> Discovered: Unreached when gossip_refused
    Connecting --> Connecting: Unreached
    Connecting --> Discovered: Untrusted when gossip_refused
    Connecting --> Connecting: Untrusted
    Active --> Discovered: Trusted when gossip_refused
    Active --> Active: Trusted
    Active --> Discovered: Unreached when gossip_refused
    Active --> Connecting: Unreached when edited
    Active --> Unreachable: Unreached
    Active --> Discovered: Untrusted when gossip_refused
    Active --> Connecting: Untrusted
    Unreachable --> Discovered: Trusted when gossip_refused
    Unreachable --> Active: Trusted
    Unreachable --> Discovered: Unreached when gossip_refused
    Unreachable --> Connecting: Unreached when edited
    Unreachable --> Unreachable: Unreached
    Unreachable --> Discovered: Untrusted when gossip_refused
    Unreachable --> Connecting: Untrusted
    Left --> Left: reconcile
```
