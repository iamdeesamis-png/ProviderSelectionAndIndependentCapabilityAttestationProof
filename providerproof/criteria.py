"""Decision criteria. Unknown evidence is never converted into a positive score."""
_VERIFIED_EVIDENCE_TOKEN=object()
class VerifiedEvidence:
 __slots__=("claims","_token")
 def __init__(self,claims,token):
  if token is not _VERIFIED_EVIDENCE_TOKEN:raise ValueError("VERIFIED_EVIDENCE_CONSTRUCTOR_PRIVATE")
  self.claims=claims;self._token=token
def _verified_evidence_from_verifier(claims):
 return VerifiedEvidence(dict(claims),_VERIFIED_EVIDENCE_TOKEN)
CRITERIA = {
 "compliance_mode_retention":{"weight":20,"critical":True,"repo43":"compliance_retention","description":"Enforceable compliance-mode retention; no privileged shortening/deletion."},
 "object_lock_legal_hold":{"weight":15,"critical":True,"repo43":"object_lock_proof","description":"Object-lock evidence, legal-hold semantics, expiry and governance."},
 "admin_separation":{"weight":15,"critical":True,"repo43":"admin_separation","description":"Writer, retention administrator, provider administrator and independent auditors are separated."},
 "receipt_signing":{"weight":15,"critical":True,"repo43":"signed_receipts","description":"Independently verifiable receipt signatures, issuer/key binding and rotation/revocation."},
 "split_view_resistance":{"weight":10,"critical":True,"repo43":"signed_head_listing","description":"Signed head snapshots, independent gossip and equivocation detection."},
 "recovery_export":{"weight":10,"critical":True,"repo43":"receipt_recovery","description":"Receipt-only recovery, export completeness and chain reconstruction."},
 "jurisdiction":{"weight":10,"critical":False,"repo43":"jurisdiction_and_data_residency","description":"Contractual jurisdiction, region, residency, subpoena and cross-border transfer evidence."},
 "cost_model":{"weight":5,"critical":False,"repo43":"cost_and_exit_model","description":"Documented pricing model, minimums, retrieval/egress, retention and exit costs."}
}
def criteria_matrix():
 return [{"criterion":k,**v,"status":"UNVERIFIED","evidence_reference":None,"score":0}
  for k,v in CRITERIA.items()]
def score_candidate(profile,attestation_result=None):
 profile_ok=(isinstance(profile,dict)
  and isinstance(profile.get("candidate_reference"),str)
  and profile.get("candidate_reference","").startswith("CANDIDATE:")
  and profile.get("status")=="UNVERIFIED"
  and profile.get("selection_status")=="NOT_SELECTED"
  and profile.get("provider_name") is None
  and profile.get("provider_legal_entity") is None
  and profile.get("account_reference") is None
  and profile.get("provider_capability_attestation_reference") is None
  and isinstance(profile.get("criteria"),list) and len(profile["criteria"])==len(CRITERIA)
  and all(isinstance(r,dict) and r.get("status")=="UNVERIFIED"
   and r.get("evidence_reference") is None and r.get("score")==0 for r in profile["criteria"]))
 if not profile_ok:
  return {"candidate_reference":"CANDIDATE:INVALID","score":0,"maximum_score":100,
   "criteria":[],"critical_missing":list(CRITERIA),"decision":"BLOCKED_INVALID_PROFILE",
   "selected":False,"selection_requires_david_approval":True,
   "reason":"Candidate profile must remain an unselected, identity-free UNVERIFIED placeholder."}
 verified_evidence={}
 if isinstance(attestation_result,VerifiedEvidence) and attestation_result._token is _VERIFIED_EVIDENCE_TOKEN:
  verified_evidence=attestation_result.claims
 results=[];score=0;critical_missing=[]
 for key,spec in CRITERIA.items():
  evidence=verified_evidence.get(key)
  ok=(isinstance(evidence,dict) and evidence.get("status")=="VERIFIED"
   and evidence.get("repo43_requirement")==spec["repo43"]
   and isinstance(evidence.get("evidence_reference"),str) and evidence["evidence_reference"].startswith("EVIDENCE:")
   and isinstance(evidence.get("evidence_digest"),str) and len(evidence["evidence_digest"])==64
   and isinstance(evidence.get("independent_verifier_reference"),str)
   and evidence.get("independent_verifier_reference","").startswith("VERIFIER:")
   and evidence.get("attestation_verified") is True)
  points=spec["weight"] if ok else 0
  score+=points
  if spec["critical"] and not ok:critical_missing.append(key)
  results.append({"criterion":key,"weight":spec["weight"],"critical":spec["critical"],
   "status":"VERIFIED" if ok else "UNVERIFIED","score":points,
   "evidence_reference":evidence.get("evidence_reference") if ok else None})
 all_verified=len(results)==len(CRITERIA) and all(x["status"]=="VERIFIED" for x in results)
 selected=bool(all_verified and not critical_missing and score==100)
 return {"candidate_reference":profile.get("candidate_reference","CANDIDATE:UNSELECTED"),
  "score":score,"maximum_score":100,"criteria":results,"critical_missing":critical_missing,
  "decision":"ELIGIBLE_FOR_DAVID_SELECTION_REVIEW" if selected else "NO_CANDIDATE_PASSES",
  "selected":False,"selection_requires_david_approval":True,
  "reason":"Every criterion requires independently verified evidence; unknowns receive zero points."}
