# ProviderSelectionAndIndependentCapabilityAttestationProof — Repo44

## Purpose and boundary

Repo44 is an offline decision-support and independent attestation-verification package for a possible future WORM provider. It defines provider-selection criteria, unselected candidate placeholders, a fail-closed evidence scoring engine, a signed capability-attestation verifier mapped to Repo43, four separate David approval gates, and a decision-record template.

**NO PROVIDER SELECTED. NO PROVIDER CONNECTED.** There is no real provider name, provider account, provider claim, provider attestation, provider credential, owner approval, network client, signup flow, payment, external account, deployment, production execution or release in this repository. The only signatures created in tests are generic ephemeral cryptographic self-tests; they are not provider attestations, provider claims or David approvals.

All candidate criteria start UNVERIFIED. Missing, stale, unsupported, self-asserted or unbound evidence receives zero points. The scoring API accepts only the private VerifiedEvidence result created by CapabilityAttestationVerifier after successful signature, issuer, key, freshness and claim-by-claim checks. A candidate can at most become eligible for David's selection review; the score never selects a provider.

## Exact live evaluation

- Providers selected: 0.
- Providers connected: 0.
- Accounts created: 0.
- Attestations verified: 0.
- Approval gates: 0/4.
- Gate states: all NOT_APPROVED.
- Provider selection: NONE.
- Provider connection: PROHIBITED_BY_CURRENT_SCOPE.
- Ceremony: NO_GO_UNCHANGED.
- Production: BLOCKED_L0.
- Execution enabled: false.

Synthetic decision-record simulation PASS does not alter this live baseline.

## Evaluation criteria matrix

| Criterion | Weight | Critical | Repo43 contract mapping |
|---|---:|---|---|
| Compliance-mode retention | 20 | Yes | compliance_retention |
| Object lock and legal hold | 15 | Yes | object_lock_proof |
| Administrator separation | 15 | Yes | admin_separation |
| Receipt signing | 15 | Yes | signed_receipts |
| Split-view resistance | 10 | Yes | signed_head_listing |
| Recovery and export | 10 | Yes | receipt_recovery |
| Jurisdiction and residency | 10 | No | jurisdiction_and_data_residency |
| Cost and exit model | 5 | No | cost_and_exit_model |
| **Total** | **100** | | |

The first six controls are critical. All eight criteria still require independently verified, current evidence before a candidate may reach ELIGIBLE_FOR_DAVID_SELECTION_REVIEW. This is not a provider selection or connection decision. Unknown evidence is zero, never a provisional pass. A candidate profile cannot contain a provider name, legal entity, account, attestation reference, verified claim, evidence reference or score.

Cost placeholders are intentionally blank: currency, storage rate, minimum commitment, retrieval/egress, retention cost and exit cost. Jurisdiction placeholders are also blank. No prices, jurisdictions, vendor claims or legal conclusions have been invented.

## Candidate profile

ProviderCandidateProfile/1 is stored at examples/candidate-unselected.json. It contains only:
- CANDIDATE:UNSELECTED;
- null provider name, legal entity, account and attestation reference;
- status=UNVERIFIED and selection_status=NOT_SELECTED;
- eight criteria with zero score and no evidence references;
- empty jurisdiction and cost placeholders.

The JSON Schema is schemas/provider-candidate-profile-v1.schema.json. Profile validation rejects identity values, a selected state, changed evidence status, changed scores, malformed criteria or missing criteria.

## Independent capability-attestation verification

ProviderCapabilityAttestation/1 is defined in schemas/provider-capability-attestation-v1.schema.json. Its signed payload binds:
- candidate reference;
- issuer and signer references;
- signature algorithm and public-key fingerprint;
- issue and expiry timestamps;
- complete claim-set digest;
- all eight Repo43-mapped claims.

Each claim must map exactly to the Repo43 requirement and include a VERIFIED status, opaque evidence reference, SHA-256 evidence digest, independent verifier reference and evidence-valid-until time. A claim is not accepted merely because a provider says it is verified.

The verifier checks:
1. schema and candidate reference;
2. issuer allowlist and signer-to-issuer binding;
3. algorithm and key fingerprint against the independently configured trust root;
4. actual public-key fingerprint and revoked-key list;
5. attestation issue/expiry and every claim's evidence freshness;
6. exact claim set and claim-by-claim Repo43 mapping;
7. complete evidence-set digest;
8. signature over the canonical payload using OpenSSL.

Supported algorithms:
- Ed25519 using OpenSSL pkeyutl;
- ECDSA P-256/SHA-256 using OpenSSL dgst.

Stale, forged, revoked, unsupported, incomplete or misbound evidence fails closed. synthetic_test_only=true is always rejected as a provider attestation. Tests generate ephemeral keys in temporary directories and sign generic test messages only; no key or synthetic provider attestation is committed.

The trust-root input is a local JSON configuration supplied only when a future independent verifier has an authoritative issuer/key pin. This repository contains no trust root and no provider attestation.

## Four independent David approval gates

No approvals are created, assumed, inferred or granted. The gates are distinct and cannot be combined:

1. DAVID_PROVIDER_SELECTION — David selects one identified candidate for evaluation.
2. DAVID_ADAPTER_IMPLEMENTATION — David separately approves writing that candidate's vendor-specific adapter.
3. DAVID_PROVIDER_CONNECTION — David separately approves connecting the exact account with the exact permission scope.
4. DAVID_FIRST_ANCHOR — David separately approves submitting one exact anchor as a single canary.

Each approval must be owner-signed, time-bounded, scope-bound, gate-specific and signed by the pinned David owner key. Each gate requires a unique approval reference. Reusing an approval across gates is rejected. Downstream approvals do not satisfy missing upstream gates. Synthetic approvals are always rejected. No David public key/trust root or signed approval is present; live state is 0/4.

## Decision record and exact questions

examples/decision-template.json is a blank ProviderSelectionDecisionRecord/1 for David. It contains ten questions and a review checklist covering:
- exact provider, legal entity and account ownership;
- compliance retention and no-shortening/no-delete guarantees;
- object-lock and legal-hold semantics;
- writer/retention-admin/provider-admin/two-auditor separation;
- receipt signing, issuer binding, key rotation and revocation;
- split-view and omission resistance;
- receipt-only recovery and export;
- jurisdiction, region and cross-border rules;
- complete cost and exit model;
- remaining evidence gaps and independent reviewers.

The four exact approval statements are included in the decision template. Each is deliberately narrow: selection does not approve implementation; implementation does not approve connection; connection does not approve anchor submission; first-anchor approval covers one named anchor only.

## Synthetic decision-record simulation

Run python3 -m providerproof simulate. The simulation validates only that:
- the blank placeholder candidate is structurally valid;
- unknown evidence scores zero and no candidate passes;
- all four gates remain unapproved;
- no provider is selected or connected;
- no provider claims, attestations or approvals are created;
- ceremony remains NO_GO_UNCHANGED and production BLOCKED_L0.

Expected result: PASS_DECISION_RECORD_ONLY, side_effects=NONE. This is not a provider evaluation, provider selection, attestation, approval or connection.

## CLI

- python3 -m providerproof live-evaluate
- python3 -m providerproof simulate
- python3 -m providerproof decision-template
- python3 -m providerproof evaluate-candidate --profile examples/candidate-unselected.json
- python3 -m providerproof verify-attestation --attestation PATH --trust-roots PATH
- python3 -m providerproof approval-status

The attestation and trust-root arguments are for a future, separately authorized evidence review. No such files or roots are supplied here. The CLI never connects to a provider.

## Repo43 relationship

Repo44 maps each selection criterion to the Repo43 contract:
- compliance-mode retention and object-lock proof;
- separated writer, retention administrator, provider administrator and auditors;
- signed receipts and signer/key lifecycle;
- signed head listings and independent split-view detection;
- receipt-only recovery.

Repo43's live baseline is preserved: 0 providers, 0 receipts, WORM NOT_VERIFIED, ceremony NO_GO_UNCHANGED, production BLOCKED_L0. Repo44 does not promote or modify Repo43.

## Safety and reproducibility

- Python standard library and already-installed OpenSSL CLI only.
- No network modules or provider SDKs.
- No install, signup, account creation, credential retrieval, secret generation, spend or phone access.
- No deployment, external execution, release, GitHub, commit, push or publish.
- Local Git repository only; zero commits and zero remotes.
- Upstream manifests are read-only and verified before/after.
- TESTS.txt is written before MANIFEST.sha256; manifest verification is run after creation.

See SECURITY.md and .ci/manifest.json.
