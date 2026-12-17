"""Synthetic decision-record simulation. Does not model or name any real provider."""
from .profile import blank_candidate,validate_candidate
from .criteria import score_candidate
from .attestation import CapabilityAttestationVerifier
from .approvals import blank_approval_state,ApprovalVerifier
from .decision import david_decision_template
from .live import evaluate_live
def run():
 profile=blank_candidate()
 pv=validate_candidate(profile)
 score=score_candidate(profile,None)
 gates=blank_approval_state()
 decision=david_decision_template()
 live=evaluate_live()
 checks={
  "placeholder_profile_valid":pv["valid"],
  "unknown_evidence_scores_zero":score["score"]==0,
  "no_candidate_passes":score["decision"]=="NO_CANDIDATE_PASSES" and not score["selected"],
  "all_four_approval_gates_unapproved":gates["approved_count"]==0 and gates["total_gates"]==4,
  "provider_selection_not_granted":decision["provider_selection"]["decision"]=="NOT_APPROVED",
  "provider_connection_prohibited":decision["explicit_constraints"]["provider_connection"] is False,
  "live_zero_providers_and_attestations":live["providers_selected"]==0 and live["providers_connected"]==0 and live["attestations_verified"]==0,
  "production_blocked":live["production"]=="BLOCKED_L0" and live["ceremony"]=="NO_GO_UNCHANGED"
 }
 return {"schema":"Repo44SyntheticDecisionRecordSimulation/1","synthetic_test_only":True,
  "decision":"PASS_DECISION_RECORD_ONLY" if all(checks.values()) else "FAIL",
  "checks":checks,"candidate_evaluation":score,"approval_state":gates,
  "live_evaluation":live,"provider_selected":False,"provider_connected":False,
  "provider_claims_created":False,"attestation_created":False,"approvals_created":False,
  "side_effects":"NONE"}
