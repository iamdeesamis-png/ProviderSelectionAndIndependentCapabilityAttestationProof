import copy,json,subprocess,sys,tempfile,unittest
from pathlib import Path
from datetime import datetime,timezone,timedelta
from providerproof.canonical import sha256,canonical_bytes
from providerproof.criteria import CRITERIA,criteria_matrix,score_candidate
from providerproof.profile import blank_candidate,validate_candidate
from providerproof.crypto import OpenSSLCrypto
from providerproof.attestation import (CapabilityAttestationVerifier,attestation_payload,
 validate_claim_mapping,REQUIRED_CLAIMS)
from providerproof.approvals import (GATES,ApprovalVerifier,blank_approval_state,approval_payload)
from providerproof.decision import david_decision_template
from providerproof.live import evaluate_live
from providerproof.simulation import run
ROOT=Path(__file__).resolve().parents[1]
NOW=datetime.now(timezone.utc)
class FixtureKeys:
 def __init__(self,algorithm):
  self.t=tempfile.TemporaryDirectory(prefix="repo44-test-keys-");self.d=Path(self.t.name)
  self.private=self.d/"private.pem";self.public=self.d/"public.pem";self.algorithm=algorithm
  if algorithm=="Ed25519":
   subprocess.run(["openssl","genpkey","-algorithm","ED25519","-out",str(self.private)],check=True,capture_output=True)
  else:
   subprocess.run(["openssl","genpkey","-algorithm","EC","-pkeyopt","ec_paramgen_curve:P-256","-out",str(self.private)],check=True,capture_output=True)
  subprocess.run(["openssl","pkey","-in",str(self.private),"-pubout","-out",str(self.public)],check=True,capture_output=True)
  self.crypto=OpenSSLCrypto();self.fingerprint=self.crypto.fingerprint(self.public)
 def close(self):self.t.cleanup()
class ProviderSelectionTests(unittest.TestCase):
 def setUp(self):
  self.profile=blank_candidate();self.crypto=OpenSSLCrypto()
 def test_criteria_weights_total_100(self):self.assertEqual(sum(x["weight"] for x in CRITERIA.values()),100)
 def test_matrix_has_eight_repo43_mapped_criteria(self):
  self.assertEqual(len(criteria_matrix()),8)
  self.assertEqual(set(REQUIRED_CLAIMS),set(CRITERIA))
 def test_blank_profile_valid_and_unselected(self):
  self.assertTrue(validate_candidate(self.profile)["valid"])
  self.assertEqual(self.profile["status"],"UNVERIFIED")
  self.assertEqual(self.profile["selection_status"],"NOT_SELECTED")
 def test_provider_identity_fields_remain_empty(self):
  self.assertIsNone(self.profile["provider_name"]);self.assertIsNone(self.profile["account_reference"])
  self.assertIsNone(self.profile["provider_capability_attestation_reference"])
 def test_candidate_self_claiming_verified_is_rejected(self):
  p=copy.deepcopy(self.profile);p["criteria"][0]["status"]="VERIFIED"
  self.assertFalse(validate_candidate(p)["valid"])
 def test_candidate_with_provider_identity_is_rejected(self):
  p=copy.deepcopy(self.profile);p["provider_name"]="Example"
  self.assertIn("PROVIDER_IDENTITY_MUST_REMAIN_UNSET",validate_candidate(p)["errors"])
 def test_candidate_selection_status_cannot_be_changed(self):
  p=copy.deepcopy(self.profile);p["selection_status"]="SELECTED"
  self.assertFalse(validate_candidate(p)["valid"])
 def test_criteria_matrix_incomplete_rejected(self):
  p=copy.deepcopy(self.profile);p["criteria"].pop()
  self.assertFalse(validate_candidate(p)["valid"])
 def test_malformed_criteria_row_fails_closed(self):
  p=copy.deepcopy(self.profile);p["criteria"][0]=None
  self.assertFalse(validate_candidate(p)["valid"])
 def test_unverified_claim_never_scores_as_pass(self):
  ev={"valid":True,"status":"VERIFIED","verified_claims":{
   k:{"status":"VERIFIED","repo43_requirement":v["repo43"],
    "evidence_reference":"EVIDENCE:TEST","evidence_digest":"a"*64,
    "independent_verifier_reference":"VERIFIER:TEST","attestation_verified":True}
   for k,v in CRITERIA.items()}}
  x=score_candidate(self.profile,ev)
  self.assertEqual(x["score"],0);self.assertFalse(x["selected"])
 def test_unverified_claim_with_verified_label_but_no_crypto_result_scores_zero(self):
  ev={"status":"NOT_VERIFIED","verified_claims":{
   k:{"status":"VERIFIED","repo43_requirement":v["repo43"],
    "evidence_reference":"EVIDENCE:TEST","evidence_digest":"a"*64,
    "independent_verifier_reference":"VERIFIER:TEST","attestation_verified":True}
   for k,v in CRITERIA.items()}}
  self.assertEqual(score_candidate(self.profile,ev)["score"],0)
 def test_arbitrary_dictionary_cannot_mint_verified_evidence(self):
  ev={"valid":True,"status":"VERIFIED","verified_claims":{k:{} for k in CRITERIA}}
  self.assertEqual(score_candidate(self.profile,ev)["score"],0)
 def test_scoring_rejects_candidate_profile_with_provider_identity(self):
  p=copy.deepcopy(self.profile);p["provider_name"]="UNAPPROVED"
  x=score_candidate(p,None)
  self.assertEqual(x["decision"],"BLOCKED_INVALID_PROFILE")
  self.assertEqual(x["score"],0)
 def test_unknown_evidence_zero_and_no_candidate_passes(self):
  x=score_candidate(self.profile,None)
  self.assertEqual(x["score"],0);self.assertEqual(x["decision"],"NO_CANDIDATE_PASSES")
  self.assertFalse(x["selected"])
 def test_all_evidence_statuses_unverified_by_default(self):
  self.assertTrue(all(x["status"]=="UNVERIFIED" and x["score"]==0 for x in self.profile["criteria"]))
 def test_claim_repo43_mapping_exact(self):
  for name,requirement in REQUIRED_CLAIMS.items():
   self.assertEqual(CRITERIA[name]["repo43"],requirement)
 def test_claim_unverified_is_rejected(self):
  c={"repo43_requirement":REQUIRED_CLAIMS["compliance_mode_retention"],"status":"UNVERIFIED"}
  self.assertEqual(validate_claim_mapping("compliance_mode_retention",c,NOW)["error"],"CLAIM_NOT_VERIFIED")
 def test_claim_wrong_repo43_mapping_is_rejected(self):
  c={"repo43_requirement":"wrong","status":"VERIFIED"}
  self.assertEqual(validate_claim_mapping("compliance_mode_retention",c,NOW)["error"],"CLAIM_REPO43_MAPPING_MISMATCH")
 def test_claim_fixture_with_stale_evidence_is_rejected(self):
  c={"repo43_requirement":REQUIRED_CLAIMS["compliance_mode_retention"],"status":"VERIFIED",
   "evidence_reference":"EVIDENCE:TEST-FIXTURE","evidence_digest":"a"*64,
   "independent_verifier_reference":"VERIFIER:TEST-FIXTURE",
   "evidence_valid_until":(NOW-timedelta(days=1)).isoformat()}
  self.assertEqual(validate_claim_mapping("compliance_mode_retention",c,NOW)["error"],"CLAIM_EVIDENCE_STALE")
 def test_claim_missing_independent_verifier_is_rejected(self):
  c={"repo43_requirement":REQUIRED_CLAIMS["compliance_mode_retention"],"status":"VERIFIED",
   "evidence_reference":"EVIDENCE:TEST","evidence_digest":"a"*64,
   "evidence_valid_until":(NOW+timedelta(days=1)).isoformat()}
  self.assertEqual(validate_claim_mapping("compliance_mode_retention",c,NOW)["error"],"CLAIM_INDEPENDENT_VERIFIER_MISSING")
 def test_candidate_score_has_all_critical_gaps(self):
  x=score_candidate(self.profile,None)
  self.assertEqual(len(x["critical_missing"]),6)
 def test_profile_json_example_valid(self):
  p=json.loads((ROOT/"examples/candidate-unselected.json").read_text())
  self.assertTrue(validate_candidate(p)["valid"])
 def test_ed25519_signature_roundtrip(self):
  k=FixtureKeys("Ed25519")
  try:
   msg=b"Repo44 generic cryptographic self-test; not a provider claim."
   sig=k.crypto.sign_test_fixture(k.algorithm,k.private,msg)
   self.assertTrue(k.crypto.verify(k.algorithm,k.public,msg,sig))
  finally:k.close()
 def test_ecdsa_signature_roundtrip(self):
  k=FixtureKeys("ECDSA-P256-SHA256")
  try:
   msg=b"Repo44 generic cryptographic self-test; not a provider claim."
   sig=k.crypto.sign_test_fixture(k.algorithm,k.private,msg)
   self.assertTrue(k.crypto.verify(k.algorithm,k.public,msg,sig))
  finally:k.close()
 def test_signature_tampering_rejected(self):
  k=FixtureKeys("Ed25519")
  try:
   msg=b"generic self-test";sig=k.crypto.sign_test_fixture(k.algorithm,k.private,msg)
   self.assertFalse(k.crypto.verify(k.algorithm,k.public,msg+b"tamper",sig))
  finally:k.close()
 def test_wrong_public_key_rejected(self):
  a=FixtureKeys("Ed25519");b=FixtureKeys("Ed25519")
  try:
   msg=b"generic self-test";sig=a.crypto.sign_test_fixture("Ed25519",a.private,msg)
   self.assertFalse(a.crypto.verify("Ed25519",b.public,msg,sig))
  finally:a.close();b.close()
 def test_unsupported_signature_algorithm_rejected(self):
  k=FixtureKeys("Ed25519")
  try:self.assertFalse(k.crypto.verify("HMAC",k.public,b"msg",b"sig"))
  finally:k.close()
 def _synthetic_attestation_fixture(self,k,issued=None,expires=None):
  r={"schema":"ProviderCapabilityAttestation/1","candidate_reference":"CANDIDATE:UNSELECTED",
   "issuer_reference":"ISSUER:TEST","signer_reference":"SIGNER:TEST",
   "algorithm":k.algorithm,"key_fingerprint":k.fingerprint,
   "issued_at":(issued or NOW-timedelta(minutes=1)).isoformat(),
   "expires_at":(expires or NOW+timedelta(days=1)).isoformat(),
   "evidence_set_digest":sha256({}),"claims":{},"synthetic_test_only":True}
  sig=k.crypto.sign_test_fixture(k.algorithm,k.private,canonical_bytes(attestation_payload(r)))
  r["signature"]={"payload_digest":sha256(attestation_payload(r)),"signature_hex":sig.hex()}
  return r
 def test_synthetic_attestation_is_never_accepted(self):
  k=FixtureKeys("Ed25519")
  try:
   root={"ISSUER:TEST":{"signer_reference":"SIGNER:TEST","algorithm":k.algorithm,
    "key_fingerprint":k.fingerprint,"public_key_path":str(k.public)}}
   x=CapabilityAttestationVerifier(k.crypto,root,now=NOW).verify(self._synthetic_attestation_fixture(k))
   self.assertFalse(x["valid"]);self.assertIn("SYNTHETIC_ATTESTATION_FORBIDDEN",x["errors"])
  finally:k.close()
 def test_forged_attestation_signature_rejected(self):
  k=FixtureKeys("Ed25519")
  try:
   root={"ISSUER:TEST":{"signer_reference":"SIGNER:TEST","algorithm":k.algorithm,
    "key_fingerprint":k.fingerprint,"public_key_path":str(k.public)}}
   r=self._synthetic_attestation_fixture(k);r["signature"]["signature_hex"]="00"*64
   x=CapabilityAttestationVerifier(k.crypto,root,now=NOW).verify(r)
   self.assertIn("ATTESTATION_SIGNATURE_INVALID",x["errors"])
  finally:k.close()
 def test_stale_attestation_rejected(self):
  k=FixtureKeys("ECDSA-P256-SHA256")
  try:
   root={"ISSUER:TEST":{"signer_reference":"SIGNER:TEST","algorithm":k.algorithm,
    "key_fingerprint":k.fingerprint,"public_key_path":str(k.public)}}
   r=self._synthetic_attestation_fixture(k,NOW-timedelta(days=10),NOW-timedelta(days=1))
   x=CapabilityAttestationVerifier(k.crypto,root,now=NOW).verify(r)
   self.assertIn("ATTESTATION_STALE_OR_INVALID_TIME",x["errors"])
  finally:k.close()
 def test_attestation_issuer_signer_mismatch_rejected(self):
  k=FixtureKeys("Ed25519")
  try:
   root={"ISSUER:TEST":{"signer_reference":"SIGNER:OTHER","algorithm":k.algorithm,
    "key_fingerprint":k.fingerprint,"public_key_path":str(k.public)}}
   x=CapabilityAttestationVerifier(k.crypto,root,now=NOW).verify(self._synthetic_attestation_fixture(k))
   self.assertIn("ISSUER_SIGNER_BINDING_MISMATCH",x["errors"])
  finally:k.close()
 def test_untrusted_attestation_issuer_rejected(self):
  k=FixtureKeys("Ed25519")
  try:
   x=CapabilityAttestationVerifier(k.crypto,{},now=NOW).verify(self._synthetic_attestation_fixture(k))
   self.assertIn("ISSUER_NOT_IN_INDEPENDENT_TRUST_STORE",x["errors"])
  finally:k.close()
 def test_revoked_attestation_signer_rejected(self):
  k=FixtureKeys("Ed25519")
  try:
   root={"ISSUER:TEST":{"signer_reference":"SIGNER:TEST","algorithm":k.algorithm,
    "key_fingerprint":k.fingerprint,"public_key_path":str(k.public)}}
   x=CapabilityAttestationVerifier(k.crypto,root,[k.fingerprint],NOW).verify(self._synthetic_attestation_fixture(k))
   self.assertIn("SIGNER_KEY_REVOKED",x["errors"])
  finally:k.close()
 def test_incomplete_attestation_claim_set_rejected(self):
  k=FixtureKeys("Ed25519")
  try:
   root={"ISSUER:TEST":{"signer_reference":"SIGNER:TEST","algorithm":k.algorithm,
    "key_fingerprint":k.fingerprint,"public_key_path":str(k.public)}}
   x=CapabilityAttestationVerifier(k.crypto,root,now=NOW).verify(self._synthetic_attestation_fixture(k))
   self.assertIn("ATTESTATION_CLAIM_SET_INCOMPLETE_OR_EXTRA",x["errors"])
  finally:k.close()
 def test_wrong_attestation_evidence_set_digest_rejected(self):
  k=FixtureKeys("Ed25519")
  try:
   root={"ISSUER:TEST":{"signer_reference":"SIGNER:TEST","algorithm":k.algorithm,
    "key_fingerprint":k.fingerprint,"public_key_path":str(k.public)}}
   r=self._synthetic_attestation_fixture(k);r["evidence_set_digest"]="f"*64
   r["signature"]["signature_hex"]=k.crypto.sign_test_fixture(k.algorithm,k.private,
    canonical_bytes(attestation_payload(r))).hex()
   r["signature"]["payload_digest"]=sha256(attestation_payload(r))
   x=CapabilityAttestationVerifier(k.crypto,root,now=NOW).verify(r)
   self.assertIn("ATTESTATION_EVIDENCE_SET_DIGEST_MISMATCH",x["errors"])
  finally:k.close()
 def test_all_four_approval_gates_start_unapproved(self):
  x=blank_approval_state()
  self.assertEqual(x["approved_count"],0);self.assertEqual(x["total_gates"],4)
  self.assertTrue(all(g["status"]=="NOT_APPROVED" for g in x["gates"]))
 def _synthetic_approval(self,gate,ref="APPROVAL:TEST"):
  return {"schema":"DavidGateApproval/1","gate_id":gate,"approval_reference":ref,
   "approver_reference":"OWNER:DAVID","target_reference":"CANDIDATE:TEST",
   "scope_digest":"a"*64,"issued_at":NOW.isoformat(),"expires_at":(NOW+timedelta(days=1)).isoformat(),
   "decision":"APPROVED","algorithm":"Ed25519","key_fingerprint":"b"*64,
   "synthetic_test_only":True,"signature":{"payload_digest":"c"*64,"signature_hex":"00"}}
 def test_synthetic_approval_never_grants_gate(self):
  a=self._synthetic_approval(GATES[0]["gate_id"])
  x=ApprovalVerifier(self.crypto,{},NOW).evaluate([a])
  self.assertEqual(x["approved_count"],0);self.assertIn("SYNTHETIC_APPROVAL_FORBIDDEN",x["errors"])
 def test_approval_reference_reuse_across_gates_detected(self):
  a=self._synthetic_approval(GATES[0]["gate_id"],"APPROVAL:REUSED")
  b=self._synthetic_approval(GATES[1]["gate_id"],"APPROVAL:REUSED")
  x=ApprovalVerifier(self.crypto,{},NOW).evaluate([a,b])
  self.assertIn("APPROVAL_REUSE_ACROSS_GATES",x["errors"]);self.assertEqual(x["approved_count"],0)
 def test_wrong_gate_identifier_rejected(self):
  a=self._synthetic_approval("DAVID_ALL_GATES")
  x=ApprovalVerifier(self.crypto,{},NOW).evaluate([a])
  self.assertEqual(x["approved_count"],0)
 def test_approval_without_owner_trust_root_rejected(self):
  a=self._synthetic_approval(GATES[0]["gate_id"]);a["synthetic_test_only"]=False
  x=ApprovalVerifier(self.crypto,{},NOW).evaluate([a])
  self.assertIn("DAVID_APPROVAL_TRUST_ROOT_NOT_CONFIGURED",x["errors"])
 def test_approval_conflation_does_not_grant_downstream_gate(self):
  a=self._synthetic_approval(GATES[0]["gate_id"])
  b=self._synthetic_approval(GATES[3]["gate_id"],"APPROVAL:FIRST-ANCHOR")
  x=ApprovalVerifier(self.crypto,{},NOW).evaluate([a,b])
  self.assertEqual(x["approved_count"],0)
  self.assertTrue(all(g["status"]=="NOT_APPROVED" for g in x["gates"]))
 def test_decision_template_contains_four_distinct_exact_approval_prompts(self):
  x=david_decision_template()
  self.assertEqual(len(x["exact_david_approval_wording"]),4)
  self.assertEqual(len(x["questions"]),10)
  self.assertTrue(all(g["status"]=="NOT_APPROVED" for g in x["approval_gates"]))
 def test_live_baseline_exactly_zero_and_blocked(self):
  x=evaluate_live()
  self.assertEqual(x["providers_selected"],0);self.assertEqual(x["providers_connected"],0)
  self.assertEqual(x["attestations_verified"],0);self.assertEqual(x["approval_count"],0)
  self.assertEqual(x["approval_total"],4);self.assertEqual(x["ceremony"],"NO_GO_UNCHANGED")
  self.assertEqual(x["production"],"BLOCKED_L0");self.assertFalse(x["execution_enabled"])
 def test_synthetic_decision_simulation_passes_without_provider_or_approval(self):
  x=run()
  self.assertEqual(x["decision"],"PASS_DECISION_RECORD_ONLY")
  self.assertFalse(x["provider_selected"]);self.assertFalse(x["provider_connected"])
  self.assertFalse(x["provider_claims_created"]);self.assertFalse(x["attestation_created"])
  self.assertFalse(x["approvals_created"]);self.assertEqual(x["side_effects"],"NONE")

 def test_fuzz_candidate_profile_values_fail_closed(self):
  for value in (None,True,0,[],{},""):
   p=copy.deepcopy(self.profile);p["provider_name"]=value
   if value is not None:self.assertFalse(validate_candidate(p)["valid"])
  for value in (None,True,0,[],{},"bad"):
   p=copy.deepcopy(self.profile);p["criteria"][0]=value
   self.assertFalse(validate_candidate(p)["valid"])
 def test_fuzz_attestation_shapes_fail_closed(self):
  k=FixtureKeys("Ed25519")
  try:
   v=CapabilityAttestationVerifier(k.crypto,{},now=NOW)
   for value in (None,True,0,[],{}, "bad"):
    x=v.verify(value)
    self.assertFalse(x["valid"])
  finally:k.close()
 def test_fuzz_attestation_signature_envelopes_fail_closed(self):
  k=FixtureKeys("Ed25519")
  try:
   root={"ISSUER:TEST":{"signer_reference":"SIGNER:TEST","algorithm":k.algorithm,
    "key_fingerprint":k.fingerprint,"public_key_path":str(k.public)}}
   for value in (None,True,0,[],{},"bad"):
    r=self._synthetic_attestation_fixture(k);r["signature"]=value
    x=CapabilityAttestationVerifier(k.crypto,root,now=NOW).verify(r)
    self.assertFalse(x["valid"])
  finally:k.close()
 def test_fuzz_approval_lists_and_references_fail_closed(self):
  v=ApprovalVerifier(self.crypto,{},NOW)
  for value in (None,True,0,{}, "bad"):
   self.assertFalse(v.evaluate(value)["all_approved"])
  for value in (None,True,0,[],{}, "bad"):
   a=self._synthetic_approval(GATES[0]["gate_id"]);a["approval_reference"]=value
   self.assertEqual(v.evaluate([a])["approved_count"],0)
 def test_fuzz_approval_gate_types_fail_closed(self):
  v=ApprovalVerifier(self.crypto,{},NOW)
  for value in (None,True,0,[],{}, "UNKNOWN"):
   a=self._synthetic_approval(GATES[0]["gate_id"]);a["gate_id"]=value
   self.assertEqual(v.evaluate([a])["approved_count"],0)
 def test_fuzz_claim_mapping_values_fail_closed(self):
  for value in (None,True,0,[],{}, "bad"):
   self.assertFalse(validate_claim_mapping("compliance_mode_retention",value,NOW)["valid"])
 def test_cli_live_evaluate_and_simulation(self):
  for cmd in ("live-evaluate","simulate","decision-template"):
   p=subprocess.run([sys.executable,"-m","providerproof",cmd],cwd=ROOT,
    capture_output=True,text=True,timeout=20)
   self.assertEqual(p.returncode,0,p.stderr);json.loads(p.stdout)
 def test_cli_candidate_evaluation_fails_closed(self):
  p=subprocess.run([sys.executable,"-m","providerproof","evaluate-candidate",
   "--profile",str(ROOT/"examples/candidate-unselected.json")],cwd=ROOT,
   capture_output=True,text=True,timeout=20)
  self.assertEqual(p.returncode,0,p.stderr)
  self.assertEqual(json.loads(p.stdout)["decision"],"NO_CANDIDATE_PASSES")
if __name__=="__main__":unittest.main(verbosity=2)
