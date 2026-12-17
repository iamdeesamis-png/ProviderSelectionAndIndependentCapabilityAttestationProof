import argparse,json,sys
from pathlib import Path
from .profile import blank_candidate,validate_candidate
from .criteria import score_candidate
from .decision import david_decision_template
from .live import evaluate_live
from .simulation import run
from .attestation import CapabilityAttestationVerifier
from .approvals import ApprovalVerifier
from .crypto import OpenSSLCrypto
def _load(path):
 try:return json.loads(Path(path).read_text())
 except Exception as e:raise SystemExit("INPUT_READ_OR_JSON_ERROR:"+str(e))
def main():
 ap=argparse.ArgumentParser(prog="provider-selection-attestation-proof")
 sp=ap.add_subparsers(dest="command",required=True)
 sp.add_parser("live-evaluate");sp.add_parser("simulate");sp.add_parser("decision-template")
 e=sp.add_parser("evaluate-candidate");e.add_argument("--profile",required=True);e.add_argument("--attestation");e.add_argument("--trust-roots")
 v=sp.add_parser("verify-attestation");v.add_argument("--attestation",required=True);v.add_argument("--trust-roots",required=True)
 g=sp.add_parser("approval-status");g.add_argument("--approvals");g.add_argument("--trust-roots")
 a=ap.parse_args()
 if a.command=="live-evaluate":out=evaluate_live()
 elif a.command=="simulate":out=run()
 elif a.command=="decision-template":out=david_decision_template()
 elif a.command=="verify-attestation":
  roots=_load(a.trust_roots);record=_load(a.attestation)
  out=CapabilityAttestationVerifier(OpenSSLCrypto(),roots.get("issuers",{}),roots.get("revoked_fingerprints",())).verify(record)
  out.pop("_scoring_evidence",None)
 elif a.command=="evaluate-candidate":
  profile=_load(a.profile);valid=validate_candidate(profile)
  if not valid["valid"]:out={"decision":"BLOCKED_INVALID_PROFILE","errors":valid["errors"]}
  else:
   ev=None
   if a.attestation and a.trust_roots:
    roots=_load(a.trust_roots);record=_load(a.attestation)
    ev=CapabilityAttestationVerifier(OpenSSLCrypto(),roots.get("issuers",{}),roots.get("revoked_fingerprints",())).verify(record).get("_scoring_evidence")
   out=score_candidate(profile,ev)
 elif a.command=="approval-status":
  roots=_load(a.trust_roots).get("owners",{}) if a.trust_roots else {}
  approvals=_load(a.approvals) if a.approvals else []
  out=ApprovalVerifier(OpenSSLCrypto(),roots).evaluate(approvals)
 print(json.dumps(out,indent=2,sort_keys=True,default=str))
if __name__=="__main__":main()
