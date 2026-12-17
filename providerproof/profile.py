"""Provider candidate schema helpers. No actual provider identities are accepted as defaults."""
from .criteria import criteria_matrix
from .canonical import valid_ref
from .errors import SchemaError
def blank_candidate(candidate_reference="CANDIDATE:UNSELECTED"):
 if not valid_ref(candidate_reference):raise SchemaError("CANDIDATE_REFERENCE_INVALID")
 return {"schema":"ProviderCandidateProfile/1","candidate_reference":candidate_reference,
  "provider_name":None,"provider_legal_entity":None,"account_reference":None,
  "status":"UNVERIFIED","selection_status":"NOT_SELECTED",
  "criteria":criteria_matrix(),
  "jurisdiction":{"status":"UNVERIFIED","region_reference":None,"contract_evidence_reference":None},
  "cost_model":{"status":"UNVERIFIED","currency":None,"storage_rate":None,
   "minimum_commitment":None,"retrieval_egress":None,"retention_cost":None,"exit_cost":None},
  "provider_capability_attestation_reference":None,
  "notes":"Placeholder only. No provider has been named, selected or connected."}
def validate_candidate(profile):
 errors=[]
 if not isinstance(profile,dict) or profile.get("schema")!="ProviderCandidateProfile/1":
  return {"valid":False,"errors":["CANDIDATE_SCHEMA_INVALID"]}
 if not valid_ref(profile.get("candidate_reference")):errors.append("CANDIDATE_REFERENCE_INVALID")
 if profile.get("status")!="UNVERIFIED":errors.append("CANDIDATE_PROFILE_MUST_REMAIN_UNVERIFIED")
 if profile.get("selection_status")!="NOT_SELECTED":errors.append("CANDIDATE_MUST_REMAIN_NOT_SELECTED")
 if profile.get("provider_name") is not None or profile.get("provider_legal_entity") is not None or profile.get("account_reference") is not None:
  errors.append("PROVIDER_IDENTITY_MUST_REMAIN_UNSET")
 if profile.get("provider_capability_attestation_reference") is not None:
  errors.append("PROVIDER_ATTESTATION_REFERENCE_MUST_REMAIN_UNSET")
 rows=profile.get("criteria")
 if not isinstance(rows,list) or len(rows)!=8:errors.append("CRITERIA_MATRIX_INCOMPLETE")
 else:
  expected={"compliance_mode_retention","object_lock_legal_hold","admin_separation",
   "receipt_signing","split_view_resistance","recovery_export","jurisdiction","cost_model"}
  try:
   if {r.get("criterion") for r in rows if isinstance(r,dict)}!=expected:
    errors.append("CRITERIA_MATRIX_KEYS_INVALID")
   for row in rows:
    if not isinstance(row,dict) or row.get("status")!="UNVERIFIED" or row.get("evidence_reference") is not None or row.get("score")!=0:
     errors.append("CANDIDATE_PROFILE_CANNOT_SELF_ASSERT_VERIFIED_EVIDENCE");break
  except Exception:errors.append("CRITERIA_MATRIX_MALFORMED")
 for section in ("jurisdiction","cost_model"):
  if not isinstance(profile.get(section),dict) or profile[section].get("status")!="UNVERIFIED":
   errors.append(section.upper()+"_MUST_REMAIN_UNVERIFIED")
 return {"valid":not errors,"errors":errors}
