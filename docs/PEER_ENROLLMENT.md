# Authenticated peer enrollment

JARVIS treats discovery and authorization as separate systems. A heartbeat may
report a URL, models, load, and availability, but none of those values enrolls a
peer or grants a capability. Outbound peer inference is available only from an
owner-enrolled `PeerInferenceEnrollment` published through
`PeerEnrollmentRegistry.replace_authenticated`.

Each immutable enrollment binds all of the following:

- the peer identity and its exact canonical HTTPS server-root origin;
- the expected remote peer key identifier and public-key SHA-256 fingerprint;
- the exact advertised model set and the single `compute.chat` scope;
- an opaque local signer handle, identified by key ID but containing no key bytes
  in the snapshot; and
- an opaque TLS trust handle used to create a verified context for that peer.

The inference runtime takes one `PeerEnrollmentSnapshot` to build a consistent
routing table. Every provider call must also use
`PeerEnrollmentResolver.authorize` immediately before dispatch and before
delivering a completed response. Authorization compares the captured generation,
peer ID, origin, remote key ID and fingerprint, local signer key ID, TLS trust ID,
scope, and model against the current generation. This live check makes
revocation, key rotation, trust replacement, scope removal, and model removal
effective for providers constructed from older snapshots.

Snapshot replacement is atomic. Callers either observe the previous generation
or the complete new generation; they never observe a partially updated model or
peer set. Removing a peer revokes it. Removing a model disables that route.

## Integration rules

- Persist route policy and peer IDs separately from enrollment trust.
- Never construct an enrollment from preference URLs, DNS results, heartbeat
  payloads, or unauthenticated capability discovery.
- Keep private keys and mutable certificate stores behind the signer and TLS
  handles; do not serialize them into route settings or snapshots.
- Build outbound providers from a single snapshot, then use the resolver for live
  authorization on every operation.
- Pass only the selected local chat provider to the inbound federation service.
  Never pass the outward inference router, which could form a peer-routing loop.
- Keep whole-model placement as the default. Layer splitting remains a separate,
  explicit adapter because it has different performance and failure semantics.
- Tool-bearing turns stay local until the federation protocol has an explicit,
  reviewed tool capability. A remote-only tool route must fail before dispatch.

## Rotation and revocation

Publish a complete replacement generation after authenticated re-enrollment.
Changing a peer key, signer key, TLS trust handle, scope, origin, or model set
invalidates providers that retain the previous binding. An empty replacement
revokes every outbound inference peer without changing discovery telemetry.
