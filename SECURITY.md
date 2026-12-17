# Repo44 security boundary

## Explicit prohibitions
- No provider selection, provider connection, account creation, signup, provider SDK, endpoint, network or external account.
- No real provider claims, provider capability attestations, provider credentials, keys, owner approvals or PII.
- No spend, phone access, deployment, production execution, release, GitHub, commit, push or publish.
- Upstream repositories are read-only.

## Fail-closed behavior
- Candidate profiles are placeholders only: provider identity fields null; all eight criteria UNVERIFIED; all scores zero; selection NOT_SELECTED.
- Unknown, self-asserted, stale, forged, revoked, unsupported or unbound evidence cannot score.
- A candidate cannot pass without all eight claim mappings, a trusted issuer/signer binding, a pinned non-revoked key, fresh evidence and a valid signature.
- Synthetic test attestations and synthetic approvals are explicitly rejected.
- Approval gates are independent and ordered: selection, adapter implementation, connection, first anchor.
- Approval references cannot be reused across gates; wrong scope, stale signatures or missing dependencies block.
- Live approval count remains 0/4.

## Cryptography
- OpenSSL CLI is invoked with fixed argument vectors, temporary message/signature files and bounded timeouts.
- Ed25519 and ECDSA P-256/SHA-256 verification supported.
- Ephemeral test keys are created only in temporary test directories and removed with those directories.
- No test key or provider-like signed claim is stored in the repository.
- The trust-root store is empty; no provider attestation is verified.

## Live state
- Providers selected: 0.
- Providers connected: 0.
- Accounts created: 0.
- Attestations verified: 0.
- Approvals: 0/4.
- Ceremony: NO_GO_UNCHANGED.
- Production: BLOCKED_L0.
- Execution enabled: false.

Synthetic simulation PASS is decision-record validation only and is not a provider claim, provider selection or authorization.
