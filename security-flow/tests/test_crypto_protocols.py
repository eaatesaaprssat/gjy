import json
import unittest
from pathlib import Path

from test_flow_engine import call, analyze_security_flows


ROOT = Path(__file__).resolve().parents[2]


def rule(folder, path):
    return json.loads((ROOT / folder / "rules" / path).read_text(encoding="utf-8"))


def facts(calls, edges):
    return {"calls": calls, "cfgEdges": [{"source": a, "target": b} for a, b in edges],
            "methods": [{"file": "sample.py", "fullName": "main", "cfgEntries": [1]}]}


class SourceProtocolTests(unittest.TestCase):
    def test_java_null_data_and_optional_no_argument_digest(self):
        policy = rule("java-analyzer", "data_protection/null_parameters.flow.json")
        assign = call(2, 2, "<operator>.assignment", "data=null", ["", "data", "null"])
        use = call(3, 3, "javax.crypto.Cipher.update:byte[](byte[])", "c.update(data)", ["c", "data"])
        digest = call(4, 4, "java.security.MessageDigest.digest:byte[]()", "md.digest()", ["md"])
        graph = facts([assign,use,digest], [(1,2),(2,3),(3,4)])
        self.assertEqual([3], [r["line"] for r in analyze_security_flows(graph,[policy])["findings"]])
        assign["arguments"][2]["code"] = "bytes"
        self.assertFalse(analyze_security_flows(graph,[policy])["findings"])

    def test_raw_rsa_requires_two_components_of_one_key(self):
        policy = rule("java-analyzer", "data_protection/raw_rsa.flow.json")
        exponent = call(2, 2, "java.security.interfaces.RSAPublicKey.getPublicExponent:int()", "k.getPublicExponent()", ["k"])
        modulus = call(3, 2, "java.security.interfaces.RSAPublicKey.getModulus:int()", "k.getModulus()", ["k"])
        operation = call(4, 2, "java.math.BigInteger.modPow:int()", "m.modPow(e,n)", ["m","e","n"])
        operation["arguments"][1]["id"] = "2"
        operation["arguments"][2]["id"] = "3"
        graph = facts([exponent, modulus, operation], [(1,2),(2,3),(3,4)])
        self.assertEqual(1, len(analyze_security_flows(graph, [policy])["findings"]))
        modulus["arguments"][0]["code"] = "unrelated"
        self.assertFalse(analyze_security_flows(graph, [policy])["findings"])

    def test_hsm_object_and_session_must_match(self):
        policy = rule("c-cpp-analyzer", "data_protection/key_lifecycle.flow.json")
        destroy = call(2, 2, "C_DestroyObject", "C_DestroyObject(session,h)", ["", "session", "h"])
        use = call(3, 3, "C_EncryptInit", "C_EncryptInit(session,m,h)", ["", "session", "m", "h"])
        graph = facts([destroy, use], [(1,2),(2,3)])
        self.assertEqual(1, len(analyze_security_flows(graph, [policy])["findings"]))
        use["arguments"][1]["code"] = "otherSession"
        self.assertFalse(analyze_security_flows(graph, [policy])["findings"])
        use["arguments"][1]["code"] = "session"
        use["arguments"][3]["code"] = "otherKey"
        self.assertFalse(analyze_security_flows(graph, [policy])["findings"])

    def test_libjwt_does_not_inspect_unrelated_decoders(self):
        policy = rule("c-cpp-analyzer", "authentication/jwt_validation.flow.json")
        decode = call(2, 2, "jwt_decode", "jwt_decode(out,t,NULL,0)", ["","out","t","NULL","0"])
        graph = facts([decode], [(1,2)])
        self.assertEqual(1, len(analyze_security_flows(graph, [policy])["findings"]))
        decode["arguments"][3]["code"] = "trusted"
        self.assertFalse(analyze_security_flows(graph, [policy])["findings"])
        decode.update(name="decode", methodFullName="image.decode")
        decode["arguments"][3]["code"] = "NULL"
        self.assertFalse(analyze_security_flows(graph, [policy])["findings"])
