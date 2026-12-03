"""Run real Joern frontends and validate safe/bypass paths, independently of web deployment."""
import json
import sys
from pathlib import Path

root = Path(__file__).resolve().parents[2]
language = sys.argv[1]
folder = {"java": "java-analyzer", "python": "python-analyzer", "cpp": "c-cpp-analyzer"}[language]
sys.path.insert(0, str(root / folder))
sys.path.insert(0, str(root / "security-flow"))
from cpg_adapter import build_cpg_facts
from governance import authorization_paths
from flow_engine import analyze_security_flows
project = Path(__file__).parent / "fixtures" / "governance" / language
work = root / "outputs" / "governance-validation" / language
result = build_cpg_facts(project, work, joern_home=r"E:\ideal\project\joern\joern-cli", timeout=180)
if result.get("status") != "SUCCESS":
    print(json.dumps(result, ensure_ascii=False))
    raise SystemExit(1)
facts = result["facts"]
findings = authorization_paths(facts)
unsafe_calls = {(c.get("file"),c.get("line")) for c in facts["calls"]
                if "unsafe" in c.get("caller","") and c.get("name")=="exportPrivateKey"}
assert findings and all((f["file"],f["line"]) in unsafe_calls for f in findings), findings
cloud = json.loads((root / folder / 'rules/data_protection/object_storage.flow.json').read_text(encoding='utf-8'))
cloud['EVENTS']['SOURCES'] = [{'api':'readSecret'}]
cloud_result = analyze_security_flows(facts,[cloud])
assert any(f['ruleId'].endswith('UNPROTECTED') for f in cloud_result['findings']), cloud_result
assert cloud_result['stats']['dataPathCount'] > 0, cloud_result
print(json.dumps(dict(language=language, status="PASS", findings=findings), ensure_ascii=False))
