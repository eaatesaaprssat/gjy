import json
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
PROJECT = ROOT.parent
sys.path.insert(0, str(ROOT))

from flow_engine import analyze_security_flows
from flow_engine import _matches
from rule_loader import load_flow_rules, matching_rule_ids


def call(node, line, name, code, arguments=None, caller="main", file="sample.py"):
    return {
        "id": str(node), "line": line, "column": 1, "name": name,
        "methodFullName": name, "code": code, "caller": caller, "file": file,
        "arguments": [
            {"id": str(node * 10 + index), "index": index, "code": value}
            for index, value in enumerate(arguments or [])
        ],
    }


class SecurityFlowEngineTest(unittest.TestCase):
    def data_rule(self):
        return {
            "ID": "TEST-STORAGE", "SPEC": "test.DataAtRest", "CATEGORY": "DATA_PROTECTION",
            "SENSITIVE": "password|secret", "EVENTS": {
                "SOURCES": [{"api": "read_secret"}],
                "PROTECTORS": [{"api": "encrypt"}],
                "SINKS": [{"api": "write_db", "requires": ["encrypted"]}],
            },
        }

    def test_unprotected_source_to_sink_is_reported(self):
        facts = {
            "calls": [call(1, 1, "read_secret", "secret = read_secret()"),
                      call(2, 2, "write_db", "write_db(secret)")],
            "ddgEdges": [{"source": "1", "target": "2"}], "cfgEdges": [], "callEdges": [],
        }
        result = analyze_security_flows(facts, [self.data_rule()])
        self.assertEqual(["TEST-STORAGE-UNPROTECTED"], [f["ruleId"] for f in result["findings"]])

    def test_protector_on_data_path_satisfies_requirement(self):
        facts = {
            "calls": [call(1, 1, "read_secret", "secret = read_secret()"),
                      call(2, 2, "encrypt", "cipher = encrypt(secret)"),
                      call(3, 3, "write_db", "write_db(cipher)")],
            "ddgEdges": [{"source": "1", "target": "2"}, {"source": "2", "target": "3"}],
            "cfgEdges": [], "callEdges": [],
        }
        result = analyze_security_flows(facts, [self.data_rule()])
        self.assertEqual([], result["findings"])
        self.assertEqual(1, result["stats"]["protectedDataPathCount"])

    def test_authentication_requires_verifier_before_success(self):
        rule = {
            "ID": "TEST-AUTH", "SPEC": "test.Identity", "CATEGORY": "AUTHENTICATION",
            "MINIMUM_STRENGTH": 2, "EVENTS": {
                "VERIFIERS": [{"api": "verify_password", "factor": "PASSWORD", "strength": 2}],
                "SUCCESS": [{"api": "create_session", "minimumStrength": 2, "minimumFactors": 1}],
            },
        }
        missing = analyze_security_flows({"calls": [call(2, 2, "create_session", "create_session()")],
                                          "ddgEdges": [], "cfgEdges": [], "callEdges": []}, [rule])
        self.assertEqual("TEST-AUTH-MISSING-VERIFIER", missing["findings"][0]["ruleId"])
        complete = analyze_security_flows({
            "calls": [call(1, 1, "verify_password", "verify_password(raw, hash)"),
                      call(2, 2, "create_session", "create_session()")],
            "ddgEdges": [], "cfgEdges": [{"source": "1", "target": "2"}], "callEdges": [],
        }, [rule])
        self.assertEqual([], complete["findings"])

    def test_all_language_rule_sets_load_and_import_match(self):
        cases = [
            (PROJECT / "python-analyzer/rules", ["sqlite3"], "PY-DATA-STORAGE"),
            (PROJECT / "c-cpp-analyzer/rules", ["openssl/ssl.h"], "CPP-DATA-TRANSPORT"),
            (PROJECT / "java-analyzer/rules", ["java.sql.Connection"], "JAVA-DATA-STORAGE"),
        ]
        for root, imports, expected in cases:
            rules = load_flow_rules([root / "data_protection", root / "authentication"])
            self.assertIn(expected, matching_rule_ids(imports, rules))
            for rule in rules:
                json.dumps(rule)

    def test_code_matching_is_opt_in_for_property_sources(self):
        property_call = call(1, 1, "<operator>.fieldAccess", "response.text")
        event = {"api": r"response\.text"}
        self.assertFalse(_matches(event, property_call))
        self.assertTrue(_matches({**event, "matchCode": True}, property_call))

    def test_protocol_order_requires_starttls_on_same_receiver(self):
        rule = {
            "ID": "TEST-PROTOCOL", "SPEC": "test.Protocol", "CATEGORY": "DATA_PROTECTION",
            "EVENTS": {}, "ORDER_CHECKS": [{
                "id": "STARTTLS", "useApi": "sendmail", "requiredApi": "starttls",
                "sameReceiver": True, "direction": "BEFORE",
            }],
        }
        unsafe = {"calls": [call(2, 2, "sendmail", "smtp.sendmail(a, b)")],
                  "ddgEdges": [], "cfgEdges": [], "callEdges": []}
        self.assertEqual("TEST-PROTOCOL-STARTTLS", analyze_security_flows(unsafe, [rule])["findings"][0]["ruleId"])
        safe = {"calls": [call(1, 1, "starttls", "smtp.starttls()"),
                          call(2, 2, "sendmail", "smtp.sendmail(a, b)")],
                "ddgEdges": [], "cfgEdges": [{"source": "1", "target": "2"}], "callEdges": []}
        self.assertEqual([], analyze_security_flows(safe, [rule])["findings"])


    def test_tls_configuration_follows_the_connection_and_context_snapshot(self):
        rule = json.loads((PROJECT / "c-cpp-analyzer/rules/data_protection/transport.flow.json").read_text())
        def invocation(node, name, code, *args):
            item = call(node, node, name, code)
            item["arguments"] = [{"index": i, "code": arg} for i, arg in enumerate(args, 1)]
            return item
        calls = [
            invocation(1, "SSL_CTX_new", "SSL_CTX_new(method)", "method"),
            invocation(2, "<operator>.assignment", "ctx = SSL_CTX_new(method)", "ctx", "SSL_CTX_new(method)"),
            invocation(3, "SSL_new", "SSL_new(ctx)", "ctx"),
            invocation(4, "<operator>.assignment", "a = SSL_new(ctx)", "a", "SSL_new(ctx)"),
            invocation(5, "SSL_CTX_set_verify", "set(ctx)", "ctx", "SSL_VERIFY_PEER", "NULL"),
            invocation(6, "SSL_new", "SSL_new(ctx)", "ctx"),
            invocation(7, "<operator>.assignment", "b = SSL_new(ctx)", "b", "SSL_new(ctx)"),
            invocation(8, "<operator>.assignment", "alias = b", "alias", "b"),
            invocation(9, "SSL_set1_host", "SSL_set1_host(alias,h)", "alias", "h"),
            invocation(10, "SSL_connect", "SSL_connect(a)", "a"),
            invocation(11, "SSL_connect", "SSL_connect(b)", "b"),
        ]
        facts = {"calls": calls, "cfgEdges": [{"source": i, "target": i+1} for i in range(1, 11)]}
        rows = analyze_security_flows(facts, [rule])["findings"]
        self.assertCountEqual([(10, "HOSTNAME"), (10, "CERTIFICATE")],
                              [(r["line"], r["ruleId"].split("-")[-1]) for r in rows])

    def test_session_requires_prior_verifier_on_every_cfg_path(self):
        rule = {"ID": "SESSION", "CATEGORY": "AUTHENTICATION", "EVENTS": {
            "SUCCESS": [{"api": "^login$"}],
            "VERIFIERS": [{"api": "^verify$", "factor": "PASSWORD", "strength": 2}],
        }}
        facts = {"calls": [call(2, 5, "verify", "verify()"), call(3, 5, "login", "login()")],
                 "methods": [{"file": "sample.py", "fullName": "main", "cfgEntries": [1]}]}
        for edges, suffix in [([(1, 2), (2, 3)], None),
                              ([(1, 2), (2, 3), (1, 3)], "MISSING-VERIFIER"),
                              ([(1, 3), (3, 2)], "SESSION-BEFORE-VERIFY")]:
            facts["cfgEdges"] = [{"source": a, "target": b} for a, b in edges]
            ids = [f["ruleId"] for f in analyze_security_flows(facts, [rule])["findings"]]
            self.assertEqual(["SESSION-" + suffix] if suffix else [], ids)


if __name__ == "__main__":
    unittest.main()
