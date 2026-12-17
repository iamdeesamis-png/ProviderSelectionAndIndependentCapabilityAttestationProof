import hashlib,json,re
def canonical_bytes(value):
 return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("utf-8")
def sha256(value):
 data=value if isinstance(value,bytes) else canonical_bytes(value)
 return hashlib.sha256(data).hexdigest()
def valid_ref(value):
 return isinstance(value,str) and bool(re.fullmatch(r"[A-Z][A-Z0-9:_./-]{2,127}",value))
def valid_digest(value):
 return isinstance(value,str) and bool(re.fullmatch(r"[0-9a-f]{64}",value))
def payload_without(record,key):
 return {k:v for k,v in record.items() if k!=key}
