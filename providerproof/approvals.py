"""Four independent owner approval gates. No approval is pre-populated."""
from datetime import datetime,timezone
from .canonical import valid_ref,sha256,canonical_bytes
from .errors import ApprovalError
GATES=(
 {"gate_id":"DAVID_PROVIDER_SELECTION","label":"David selection approval","depends_on":[]},
 {"gate_id":"DAVID_ADAPTER_IMPLEMENTATION","label":"Adapter-implementation approval","depends_on":["DAVID_PROVIDER_SELECTION"]},
 {"gate_id":"DAVID_PROVIDER_CONNECTION","label":"Provider-connection approval","depends_on":["DAVID_PROVIDER_SELECTION","DAVID_ADAPTER_IMPLEMENTATION"]},
 {"gate_id":"DAVID_FIRST_ANCHOR","label":"First-anchor submission approval","depends_on":["DAVID_PROVIDER_SELECTION","DAVID_ADAPTER_IMPLEMENTATION","DAVID_PROVIDER_CONNECTION"]}
)
def blank_approval_state():
 return {"schema":"ProviderApprovalState/1","approvals":[],
  "gates":[{"gate_id":g["gate_id"],"label":g["label"],"status":"NOT_APPROVED",
   "approval_reference":None,"depends_on":g["depends_on"]} for g in GATES],
  "approved_count":0,"total_gates":4}
def approval_payload(a):
 return {k:a[k] for k in ("schema","gate_id","approval_reference","approver_reference",
  "target_reference","scope_digest","issued_at","expires_at","decision","algorithm",
  "key_fingerprint","synthetic_test_only")}
class ApprovalVerifier:
 def __init__(self,crypto,owner_trust_roots,now=None):
  self.crypto=crypto;self.roots=owner_trust_roots;self.now=now or datetime.now(timezone.utc)
 def evaluate(self,approvals):
  errors=[];valid_by_gate={};refs={}
  if not isinstance(approvals,list):
   return {"schema":"ProviderApprovalState/1","gates":blank_approval_state()["gates"],
    "approved_count":0,"total_gates":4,"all_approved":False,
    "errors":["APPROVAL_LIST_MALFORMED"]}
  for a in approvals:
   if not isinstance(a,dict):errors.append("APPROVAL_RECORD_MALFORMED");continue
   gate=a.get("gate_id");ref=a.get("approval_reference")
   if not isinstance(ref,str) or not valid_ref(ref):errors.append("APPROVAL_REFERENCE_INVALID");continue
   if ref in refs:errors.append("APPROVAL_REUSE_ACROSS_GATES");continue
   refs[ref]=gate
   if not isinstance(gate,str) or gate not in {g["gate_id"] for g in GATES}:
    errors.append("UNKNOWN_APPROVAL_GATE");continue
   if gate in valid_by_gate:errors.append("MULTIPLE_APPROVALS_FOR_SAME_GATE");continue
   if a.get("schema")!="DavidGateApproval/1":errors.append("APPROVAL_SCHEMA_INVALID");continue
   if a.get("synthetic_test_only") is True:errors.append("SYNTHETIC_APPROVAL_FORBIDDEN");continue
   if a.get("approver_reference")!="OWNER:DAVID":errors.append("DAVID_OWNER_APPROVER_REQUIRED");continue
   if not valid_ref(ref) or not valid_ref(a.get("target_reference")):errors.append("APPROVAL_REFERENCE_INVALID");continue
   if a.get("decision")!="APPROVED":errors.append("EXPLICIT_APPROVAL_REQUIRED");continue
   root=self.roots.get(a.get("approver_reference"))
   if not isinstance(root,dict):errors.append("DAVID_APPROVAL_TRUST_ROOT_NOT_CONFIGURED");continue
   if root.get("algorithm") not in ("Ed25519","ECDSA-P256-SHA256"):errors.append("DAVID_APPROVAL_ALGORITHM_UNSUPPORTED");continue
   try:
    if self.crypto.fingerprint(root["public_key_path"])!=root.get("key_fingerprint"):
     errors.append("DAVID_APPROVAL_TRUST_ROOT_FINGERPRINT_INVALID");continue
    if a.get("algorithm")!=root["algorithm"] or a.get("key_fingerprint")!=root["key_fingerprint"]:
     errors.append("DAVID_APPROVAL_SIGNER_BINDING_MISMATCH");continue
    issued=datetime.fromisoformat(a["issued_at"].replace("Z","+00:00"))
    expires=datetime.fromisoformat(a["expires_at"].replace("Z","+00:00"))
    if issued.tzinfo is None or expires.tzinfo is None or issued>self.now or expires<=self.now:
     errors.append("APPROVAL_STALE_OR_INVALID_TIME");continue
    sig=a["signature"]
    if sig.get("payload_digest")!=sha256(approval_payload(a)):errors.append("APPROVAL_PAYLOAD_DIGEST_INVALID");continue
    if not self.crypto.verify(root["algorithm"],root["public_key_path"],
      canonical_bytes(approval_payload(a)),bytes.fromhex(sig["signature_hex"])):
     errors.append("APPROVAL_SIGNATURE_INVALID");continue
    if a.get("scope_digest")!=sha256({"gate_id":gate,"target_reference":a["target_reference"]}):
     errors.append("APPROVAL_SCOPE_BINDING_INVALID");continue
    valid_by_gate[gate]=a
   except Exception:errors.append("APPROVAL_SIGNATURE_OR_TIME_MALFORMED")
  results=[]
  for g in GATES:
   missing=[d for d in g["depends_on"] if d not in valid_by_gate]
   a=valid_by_gate.get(g["gate_id"])
   ok=bool(a and not missing)
   results.append({"gate_id":g["gate_id"],"label":g["label"],
    "status":"APPROVED" if ok else "NOT_APPROVED",
    "approval_reference":a["approval_reference"] if ok else None,
    "missing_dependencies":missing})
  return {"schema":"ProviderApprovalState/1","gates":results,
   "approved_count":sum(x["status"]=="APPROVED" for x in results),
   "total_gates":4,"all_approved":all(x["status"]=="APPROVED" for x in results),
   "errors":list(dict.fromkeys(errors))}
