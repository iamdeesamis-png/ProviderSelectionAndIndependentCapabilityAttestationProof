class ProofError(Exception): pass
class SchemaError(ProofError): pass
class SignatureError(ProofError): pass
class ApprovalError(ProofError): pass
