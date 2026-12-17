#!/bin/sh
# Offline Repo44 proof checks. No provider selection or connection is possible here.
set -eu
cd "$(dirname "$0")"
python3 -m compileall -q providerproof tests
python3 -m unittest discover -s tests -v
python3 -m providerproof live-evaluate
python3 -m providerproof simulate
python3 -m providerproof decision-template
python3 -m providerproof evaluate-candidate --profile examples/candidate-unselected.json
python3 - <<'PY'
from pathlib import Path
import ast
root=Path("providerproof")
for p in root.glob("*.py"):
 tree=ast.parse(p.read_text())
 for n in ast.walk(tree):
  if isinstance(n,ast.Import):
   names={x.name.split(".")[0] for x in n.names}
  elif isinstance(n,ast.ImportFrom):
   names={n.module.split(".")[0]} if n.module else set()
  else:continue
  forbidden={"socket","urllib","http","requests","httpx","boto3","botocore","google","azure","oci","paramiko","ftplib"}
  assert not (names & forbidden),f"network/provider import in {p}: {names & forbidden}"
print("STATIC_NETWORK_PROVIDER_IMPORT_SCAN=PASS")
PY
