"""Local OpenSSL signature adapter. No network and no key generation outside test temp dirs."""
import subprocess,tempfile
from pathlib import Path
from .canonical import sha256
from .errors import SignatureError
class OpenSSLCrypto:
 def __init__(self,openssl="openssl"):self.openssl=openssl
 def fingerprint(self,public_key_path):
  p=Path(public_key_path)
  if not p.is_file():raise SignatureError("PUBLIC_KEY_FILE_MISSING")
  return sha256(p.read_bytes())
 def _run(self,args):
  try:
   p=subprocess.run([self.openssl,*args],capture_output=True,check=False,timeout=10)
  except (OSError,subprocess.TimeoutExpired) as e:raise SignatureError("OPENSSL_OPERATION_FAILED") from e
  if p.returncode:raise SignatureError("OPENSSL_SIGNATURE_OPERATION_FAILED")
  return p.stdout
 def verify(self,algorithm,public_key_path,message,signature):
  if algorithm not in ("Ed25519","ECDSA-P256-SHA256"):return False
  if not isinstance(signature,bytes) or not signature:return False
  with tempfile.TemporaryDirectory(prefix="repo44-verify-") as td:
   msg=Path(td)/"message.bin";sig=Path(td)/"signature.bin";msg.write_bytes(message);sig.write_bytes(signature)
   if algorithm=="Ed25519":
    args=["pkeyutl","-verify","-pubin","-inkey",str(public_key_path),"-rawin","-in",str(msg),"-sigfile",str(sig)]
   else:
    args=["dgst","-sha256","-verify",str(public_key_path),"-signature",str(sig),str(msg)]
   try:
    p=subprocess.run([self.openssl,*args],capture_output=True,check=False,timeout=10)
   except (OSError,subprocess.TimeoutExpired):return False
   return p.returncode==0
 def sign_test_fixture(self,algorithm,private_key_path,message):
  """Test-only helper. Never emits an attestation or approval."""
  with tempfile.TemporaryDirectory(prefix="repo44-sign-test-") as td:
   msg=Path(td)/"message.bin";sig=Path(td)/"signature.bin";msg.write_bytes(message)
   if algorithm=="Ed25519":
    args=["pkeyutl","-sign","-inkey",str(private_key_path),"-rawin","-in",str(msg),"-out",str(sig)]
   elif algorithm=="ECDSA-P256-SHA256":
    args=["dgst","-sha256","-sign",str(private_key_path),"-out",str(sig),str(msg)]
   else:raise SignatureError("SIGNATURE_ALGORITHM_UNSUPPORTED")
   self._run(args)
   return sig.read_bytes()
