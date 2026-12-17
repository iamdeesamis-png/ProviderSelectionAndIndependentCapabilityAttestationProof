"""Decision record template only; no provider or owner decision is made here."""
from .approvals import GATES,blank_approval_state
def david_decision_template():
 return {"schema":"ProviderSelectionDecisionRecord/1","decision_status":"NOT_DECIDED",
  "provider_selection":{"provider_reference":None,"provider_legal_entity":None,
   "account_reference":None,"decision":"NOT_APPROVED"},
  "questions":[
   {"id":"Q1","question":"Which provider and exact legal entity/account are being considered?","required_evidence":"Official provider identity and account-ownership evidence","answer":None},
   {"id":"Q2","question":"Does the service enforce compliance-mode retention with no privileged shortening or deletion?","required_evidence":"Authoritative contract, configuration and independent test evidence","answer":None},
   {"id":"Q3","question":"What object-lock and legal-hold guarantees apply, including expiry and governance?","required_evidence":"Authoritative retention/object-lock documentation and independent verification","answer":None},
   {"id":"Q4","question":"Are writer, retention administrator, provider administrator and two auditors operationally independent?","required_evidence":"Role matrix, distinct operators and recovery-path evidence","answer":None},
   {"id":"Q5","question":"How are receipts signed, keys pinned, rotated and revoked?","required_evidence":"Issuer-bound attestation, key fingerprints and revocation/rotation process","answer":None},
   {"id":"Q6","question":"How are split views, omissions and equivocation detected?","required_evidence":"Signed head API contract and two-verifier test evidence","answer":None},
   {"id":"Q7","question":"Can the anchor chain be recovered and exported using provider receipts alone?","required_evidence":"Complete export format and independently witnessed recovery test","answer":None},
   {"id":"Q8","question":"Which jurisdiction, region, residency and cross-border rules apply?","required_evidence":"Contractual and legal evidence reviewed by accountable counsel","answer":None},
   {"id":"Q9","question":"What is the full cost and exit model?","required_evidence":"Storage, retention, requests, retrieval, egress, minimums, taxes and termination schedule","answer":None},
   {"id":"Q10","question":"What evidence gaps remain, and who independently verified each claim?","required_evidence":"Claim-by-claim Repo43 evidence mapping","answer":None}
  ],
  "approval_gates":[{"gate_id":g["gate_id"],"label":g["label"],
   "status":"NOT_APPROVED","approval_reference":None} for g in GATES],
  "exact_david_approval_wording":{
   "DAVID_PROVIDER_SELECTION":"I, David, approve selecting candidate [CANDIDATE_REFERENCE] for evaluation only, based on decision record [DECISION_RECORD_DIGEST]. This does not authorize adapter implementation, provider connection, account creation, or anchor submission.",
   "DAVID_ADAPTER_IMPLEMENTATION":"I, David, separately approve writing the vendor-specific adapter for [CANDIDATE_REFERENCE] under scope [IMPLEMENTATION_SCOPE_DIGEST]. This does not authorize provider connection, account creation, or anchor submission.",
   "DAVID_PROVIDER_CONNECTION":"I, David, separately approve connecting [CANDIDATE_REFERENCE] account [OPAQUE_ACCOUNT_REFERENCE] with permission scope [PERMISSION_SCOPE_DIGEST]. This does not authorize anchor submission or production use.",
   "DAVID_FIRST_ANCHOR":"I, David, separately approve submitting exactly anchor [ANCHOR_DIGEST] to [OPAQUE_ACCOUNT_REFERENCE] under retention policy [RETENTION_POLICY_DIGEST]. This is a single-anchor canary only and does not authorize further submissions or production."},
  "approval_state":blank_approval_state(),
  "owner_decision":{"approver_reference":"OWNER:DAVID","decision":"NOT_GIVEN",
   "decision_timestamp":None,"scope_digest":None},
  "explicit_constraints":{"provider_selection":False,"provider_connection":False,
   "real_accounts":False,"real_attestations":False,"spend":False,
   "network":False,"production":False},
  "review_checklist":[
   "Provider identity and account ownership independently established",
   "All eight evaluation criteria supported by current authoritative evidence",
   "Repo43 requirement mapping verified claim by claim",
   "Issuer and signer identity bound to independently pinned trust root",
   "Attestation freshness, signature, revocation and key status verified",
   "Administrator separation independently demonstrated",
   "No single administrator can delete or shorten locked retention",
   "Two independent auditors verify receipt and head observations",
   "Split-view and omission controls independently tested",
   "Receipt-only recovery and export independently tested",
   "Jurisdiction and complete cost/exit model reviewed",
   "David's selection, implementation, connection and first-anchor approvals remain separate"
  ]}
