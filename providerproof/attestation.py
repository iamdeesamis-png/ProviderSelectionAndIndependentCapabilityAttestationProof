"""Independent capability attestation verification. Missing/unknown claims fail closed."""
from datetime import datetime,timezone
from .canonical import canonical_bytes,sha256,valid_ref,valid_digest
from .criteria import CRITERIA,_verified_evidence_from_verifier
REQUIRED_CLAIMS={k:v["repo43"] for k,v in CRITERIA.items()}
def attestation_payload(record):
 return {k:record[k] for k in ("schema","candidate_reference","issuer_reference","signer_reference",
  "algorithm","key_fingerprint","issued_at","expires_at","evidence_set_digest","claims")}
def validate_claim_mapping(claim_name,claim,now=None):
 now=now or datetime.now(timezone.utc);expected=REQUIRED_CLAIMS.get(claim_name)
 if expected is None:return {"valid":False,"error":"UNKNOWN_CRITERION"}
 if not isinstance(claim,dict):return {"valid":False,"error":"CLAIM_MALFORMED"}
 if claim.get("repo43_requirement")!=expected:return {"valid":False,"error":"CLAIM_REPO43_MAPPING_MISMATCH"}
 if claim.get("status")!="VERIFIED":return {"valid":False,"error":"CLAIM_NOT_VERIFIED"}
 if not valid_ref(claim.get("evidence_reference")) or not valid_digest(claim.get("evidence_digest")):
  return {"valid":False,"error":"CLAIM_EVIDENCE_REFERENCE_OR_DIGEST_INVALID"}
 if not valid_ref(claim.get("independent_verifier_reference")):
  return {"valid":False,"error":"CLAIM_INDEPENDENT_VERIFIER_MISSING"}
 try:
  until=datetime.fromisoformat(claim["evidence_valid_until"].replace("Z","+00:00"))
  if until.tzinfo is None or until<=now:return {"valid":False,"error":"CLAIM_EVIDENCE_STALE"}
 except Exception:return {"valid":False,"error":"CLAIM_EVIDENCE_TIME_INVALID"}
 return {"valid":True,"repo43_requirement":expected}
class CapabilityAttestationVerifier:
 def __init__(self,crypto,trust_roots,revoked_fingerprints=(),now=None):
  self.crypto=crypto;self.trust_roots=trust_roots if isinstance(trust_roots,dict) else {}
  self.revoked=set(revoked_fingerprints) if isinstance(revoked_fingerprints,(list,tuple,set)) else set()
  self.now=now or datetime.now(timezone.utc)
 def verify(self,record):
  errors=[];verified={}
  if not isinstance(record,dict) or record.get("schema")!="ProviderCapabilityAttestation/1":
   return {"valid":False,"status":"NOT_VERIFIED","verified_claims":{},"errors":["ATTESTATION_SCHEMA_INVALID"]}
  if record.get("synthetic_test_only") is True:errors.append("SYNTHETIC_ATTESTATION_FORBIDDEN")
  candidate=record.get("candidate_reference")
  if not valid_ref(candidate) or not candidate.startswith("CANDIDATE:"):
   errors.append("CANDIDATE_REFERENCE_INVALID")
  for k in ("issuer_reference","signer_reference"):
   if not valid_ref(record.get(k)):errors.append(k.upper()+"_INVALID")
  alg=record.get("algorithm")
  if alg not in ("Ed25519","ECDSA-P256-SHA256"):errors.append("SIGNATURE_ALGORITHM_UNSUPPORTED")
  root=self.trust_roots.get(record.get("issuer_reference"))
  root_ok=isinstance(root,dict)
  if not root_ok:errors.append("ISSUER_NOT_IN_INDEPENDENT_TRUST_STORE")
  else:
   if record.get("signer_reference")!=root.get("signer_reference"):errors.append("ISSUER_SIGNER_BINDING_MISMATCH")
   if alg!=root.get("algorithm"):errors.append("ISSUER_ALGORITHM_BINDING_MISMATCH")
   if record.get("key_fingerprint")!=root.get("key_fingerprint"):errors.append("SIGNER_KEY_FINGERPRINT_MISMATCH")
   if record.get("key_fingerprint") in self.revoked:errors.append("SIGNER_KEY_REVOKED")
   try:
    if self.crypto.fingerprint(root["public_key_path"])!=root.get("key_fingerprint"):
     errors.append("TRUST_ROOT_PUBLIC_KEY_FINGERPRINT_INVALID")
   except Exception:errors.append("TRUST_ROOT_PUBLIC_KEY_UNAVAILABLE")
  try:
   issued=datetime.fromisoformat(record["issued_at"].replace("Z","+00:00"))
   expires=datetime.fromisoformat(record["expires_at"].replace("Z","+00:00"))
   if issued.tzinfo is None or expires.tzinfo is None or issued>self.now or expires<=self.now or expires<=issued:
    errors.append("ATTESTATION_STALE_OR_INVALID_TIME")
  except Exception:errors.append("ATTESTATION_TIME_INVALID")
  claims=record.get("claims")
  if not isinstance(claims,dict):claims={}
  if set(claims)!=set(REQUIRED_CLAIMS):errors.append("ATTESTATION_CLAIM_SET_INCOMPLETE_OR_EXTRA")
  for name in REQUIRED_CLAIMS:
   result=validate_claim_mapping(name,claims.get(name),self.now)
   if not result["valid"]:errors.append(result["error"]+":"+name)
   else:
    c=claims[name]
    verified[name]={"status":"VERIFIED","repo43_requirement":result["repo43_requirement"],
     "evidence_reference":c["evidence_reference"],"evidence_digest":c["evidence_digest"],
     "independent_verifier_reference":c["independent_verifier_reference"],
     "attestation_verified":False}
  try:
   if record.get("evidence_set_digest")!=sha256(claims):
    errors.append("ATTESTATION_EVIDENCE_SET_DIGEST_MISMATCH")
  except Exception:errors.append("ATTESTATION_EVIDENCE_SET_MALFORMED")
  # Always verify signature when the pinned root and envelope are available,
  # even if another field is invalid, so forged evidence is separately identified.
  if root_ok and alg in ("Ed25519","ECDSA-P256-SHA256"):
   try:
    sig=record.get("signature",{})
    if not isinstance(sig,dict):raise ValueError("signature envelope")
    payload=attestation_payload(record)
    if sig.get("payload_digest")!=sha256(payload):errors.append("ATTESTATION_PAYLOAD_DIGEST_MISMATCH")
    raw=bytes.fromhex(sig.get("signature_hex",""))
    if not self.crypto.verify(alg,root["public_key_path"],canonical_bytes(payload),raw):
     errors.append("ATTESTATION_SIGNATURE_INVALID")
   except Exception:errors.append("ATTESTATION_SIGNATURE_MALFORMED")
  valid=not errors and len(verified)==len(REQUIRED_CLAIMS)
  if valid:
   for item in verified.values():item["attestation_verified"]=True
  result={"valid":valid,"status":"VERIFIED" if valid else "NOT_VERIFIED",
   "candidate_reference":candidate,"verified_claims":verified if valid else {},
   "verified_claim_count":len(verified) if valid else 0,
   "issuer_reference":record.get("issuer_reference") if valid else None,
   "signer_fingerprint":record.get("key_fingerprint") if valid else None,
   "errors":list(dict.fromkeys(errors))}
  result["_scoring_evidence"]=_verified_evidence_from_verifier(verified) if valid else None
  return result
