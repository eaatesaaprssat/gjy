import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
ANALYZER = ROOT / "analyzer.py"


class AnalyzerIntegrationTest(unittest.TestCase):
    def run_scan(self, source: str):
        test_work = ROOT / ".test-work"
        test_work.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=test_work) as temp:
            project = Path(temp)
            (project / "sample.py").write_text(source, encoding="utf-8")
            output = project / "result.json"
            completed = subprocess.run(
                [sys.executable, str(ANALYZER), "--project", str(project), "--output", str(output)],
                capture_output=True, text=True, encoding="utf-8", timeout=30,
            )
            self.assertEqual(0, completed.returncode, completed.stderr)
            return json.loads(output.read_text(encoding="utf-8"))

    def test_detects_alias_ecb_hardcoded_key_and_weak_hash(self):
        result = self.run_scan(
            "from Crypto.Cipher import AES as A\n"
            "import hashlib as h\n"
            "key = b'12345678'\n"
            "cipher = A.new(key, A.MODE_ECB)\n"
            "digest = h.md5(b'data').digest()\n"
        )
        rules = {item["ruleId"] for item in result["findings"]}
        self.assertEqual(["PY-SEM-HASHLIB-CONSTRAINT"], [item["ruleId"] for item in result["findings"] if item.get("equivalentAstRule") == "PY-CRYPTO-001"])
        at_call = [item for item in result["findings"] if item["line"] == 4]
        self.assertCountEqual(
            ["PY-CRYPTO-003", "PY-CRYPTO-004", "PY-CRYPTO-005"],
            [item.get("equivalentAstRule", item["ruleId"]) for item in at_call],
        )

    def test_detects_fixed_iv_tls_and_weak_random(self):
        result = self.run_scan(
            "import random\n"
            "import requests\n"
            "from cryptography.hazmat.primitives.ciphers import modes\n"
            "iv = b'0123456789abcdef'\n"
            "mode = modes.CBC(iv)\n"
            "key = random.randbytes(16)\n"
            "requests.get('https://example.test', verify=False)\n"
        )
        rules = {item["ruleId"] for item in result["findings"]}
        self.assertIn("PY-CRYPTO-007", rules)
        self.assertIn("PY-CRYPTO-009", rules)
        self.assertIn("PY-CRYPTO-010", rules)

    def test_secure_cipher_parameters_still_need_key_management_evidence(self):
        result = self.run_scan(
            "import os\n"
            "from Crypto.Cipher import AES\n"
            "key = os.urandom(32)\n"
            "nonce = os.urandom(12)\n"
            "cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)\n"
        )
        self.assertEqual(["PY-LOCAL-KEY-LIFECYCLE-LIFECYCLE-GAPS"],
                         [item["ruleId"] for item in result["findings"]])
        self.assertEqual(3, result["findings"][0]["line"])
        evidence = result["protocolStats"]["securityFlow"]["keyLifecycleEvidence"]
        self.assertEqual(["BACKUP", "DESTROY", "RESTORE", "ROTATE"], evidence[0]["missingStages"])

    def test_detects_sm4_constraints_and_order(self):
        result = self.run_scan(
            "from gmssl import sm4\n"
            "cipher = sm4.CryptSM4()\n"
            "cipher.crypt_ecb(b'plaintext')\n"
            "cipher.set_key(b'short-key', sm4.SM4_ENCRYPT)\n"
            "cipher.crypt_cbc(b'fixed-iv', b'plaintext')\n"
        )
        rules = {item["ruleId"] for item in result["findings"]}
        self.assertTrue({
            "PY-GM-SM4-001", "PY-GM-SM4-002", "PY-GM-SM4-003",
            "PY-GM-SM4-004", "PY-GM-SM4-005", "PY-GM-SM4-006",
        }.issubset(rules))

    def test_detects_sm2_parameters_and_signing_random(self):
        result = self.run_scan(
            "from gmssl import sm2\n"
            "private_key = '11' * 31\n"
            "public_key = '22' * 60\n"
            "cipher = sm2.CryptSM2(private_key=private_key, public_key=public_key, mode=0)\n"
            "signature = cipher.sign(b'digest', '33' * 32)\n"
        )
        rules = {item["ruleId"] for item in result["findings"]}
        self.assertTrue({
            "PY-GM-SM2-001", "PY-GM-SM2-002", "PY-GM-SM2-003",
            "PY-GM-SM2-004", "PY-GM-SM2-006",
        }.issubset(rules))

    def test_secure_sm4_flow_has_no_gm_finding(self):
        result = self.run_scan(
            "import os\n"
            "from gmssl import sm4\n"
            "cipher = sm4.CryptSM4()\n"
            "cipher.set_key(os.urandom(16), sm4.SM4_ENCRYPT)\n"
            "cipher.crypt_cbc(os.urandom(16), b'plaintext')\n"
        )
        gm_findings = [item for item in result["findings"] if item["ruleId"].startswith("PY-GM-")]
        self.assertEqual([], gm_findings)


if __name__ == "__main__":
    unittest.main()
