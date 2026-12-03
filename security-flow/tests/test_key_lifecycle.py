import json
from pathlib import Path
import unittest

from test_flow_engine import analyze_security_flows


ROOT = Path(__file__).resolve().parents[2]


def call(node, name, args=None, references=None):
    return {"id": str(node), "name": name if name.startswith("<operator>.") else name.split(":")[0].split(".")[-1], "methodFullName": name,
            "code": name + "(" + ",".join((args or {}).values()) + ")", "file": "Example.java",
            "line": node, "caller": "example", "arguments": [
                {"index": i, "id": str((references or {}).get(i, f"arg-{node}-{i}")), "code": value}
                for i, value in (args or {}).items()]}


def azure_graph():
    api = "com.azure.security.keyvault.keys.KeyClient."
    calls = [
        call(2, api+"createKey:", {0: "client", 1: '"key-a"'}),
        call(3, "<operator>.assignment", {1: "key", 2: "createKey()"}, {2: 2}),
        call(4, "getId", {0: "key"}),
        call(5, "keyIdentifier", {0: "builder", 1: "getId()"}, {1: 4}),
        call(6, "buildClient", {0: "keyIdentifier()"}, {0: 5}),
        call(7, "<operator>.assignment", {1: "crypto", 2: "buildClient()"}, {2: 6}),
        call(8, "encrypt", {0: "crypto", 1: "algorithm", 2: "data"}),
        call(9, api+"backupKey:", {0: "client", 1: '"key-a"'}),
        call(10, "<operator>.assignment", {1: "blob", 2: "backupKey()"}, {2: 9}),
        call(11, api+"rotateKey:", {0: "client", 1: '"key-a"'}),
        call(12, api+"beginDeleteKey:", {0: "client", 1: '"key-a"'}),
        call(13, api+"purgeDeletedKey:", {0: "client", 1: '"key-a"'}),
        call(14, api+"restoreKeyBackup:", {0: "client", 1: "blob"}),
        call(15, api+"beginDeleteKey:", {0: "client", 1: '"key-a"'}),
        call(16, api+"purgeDeletedKey:", {0: "client", 1: '"key-a"'}),
    ]
    facts = {"calls": calls, "methods": [{"file": "Example.java", "fullName": "example", "cfgEntries": [1]}],
             "cfgEdges": [{"source": n, "target": n+1, "method": "example", "file": "Example.java"} for n in range(1, 17)]}
    rule = json.loads((ROOT / "java-analyzer/rules/data_protection/azure_key_lifecycle.flow.json").read_text(encoding="utf8"))
    return facts, rule


class KeyLifecycleTests(unittest.TestCase):
    def test_sdk_constructor_block_preserves_the_key_name(self):
        graph, rule = azure_graph()
        creation = next(c for c in graph["calls"] if c["line"] == 2)
        creation["arguments"][1].update(code="new Options(\"key-a\")",valueCode="options",valueId="options-value")
        graph["calls"].append(call(20,"ANY.<init>:",{0:"options",1:'"key-a"'}))
        graph["cfgEdges"] = [e for e in graph["cfgEdges"] if e["source"] != 1]
        graph["cfgEdges"].extend([{"source":1,"target":20},{"source":20,"target":2}])
        _, key = self.result(graph,rule)
        self.assertEqual([],key["missingStages"])

    def test_cancel_deletion_and_disable_rotation_reopen_the_gaps(self):
        rule = json.loads((ROOT / "python-analyzer/rules/data_protection/key_lifecycle.flow.json").read_text(encoding="utf8"))
        calls = [call(2,"boto3.client",{1:'"kms"'}),
                 call(3,"<operator>.assignment",{1:"client",2:"client()"},{2:2}),
                 call(4,"create_key",{0:"client"}),
                 call(5,"<operator>.assignment",{1:"response",2:"create_key()"},{2:4}),
                 call(6,"<operator>.indexAccess",{1:"response",2:'"KeyMetadata"'}),
                 call(7,"<operator>.indexAccess",{1:"response[KeyMetadata]",2:'"KeyId"'},{1:6}),
                 call(8,"<operator>.assignment",{1:"key",2:"response[KeyMetadata][KeyId]"},{2:7})]
        for node, name in [(9,"encrypt"),(10,"enable_key_rotation"),(11,"schedule_key_deletion"),
                           (12,"cancel_key_deletion"),(13,"disable_key_rotation")]:
            event = call(node,name,{0:"client",1:"key"})
            event["arguments"][1]["keyword"]="KeyId"
            calls.append(event)
        graph={"calls":calls,"methods":[{"file":"Example.java","fullName":"example","cfgEntries":[1]}],
               "cfgEdges":[{"source":n,"target":n+1} for n in range(1,14)]}
        result=analyze_security_flows(graph,[rule])
        key=next(row for row in result["stats"]["keyLifecycleEvidence"] if row["line"] == 4)
        self.assertEqual(["DESTROY","ROTATE"],key["missingStages"])
        self.assertEqual(["DISABLED"],key["exitStates"])

    def test_conditional_helper_destruction_cannot_cover_all_paths(self):
        rule = json.loads((ROOT / "java-analyzer/rules/data_protection/local_key_lifecycle.flow.json").read_text(encoding="utf8"))
        for conditional in (False, True):
            calls = [call(2,"javax.crypto.KeyGenerator.generateKey:", {0:"generator"}),
                     call(3,"<operator>.assignment",{1:"key",2:"generateKey()"},{2:2}),
                     call(4,"javax.crypto.Cipher.init:",{0:"cipher",2:"key"}),
                     call(5,"retire",{1:"key"}),
                     {**call(11,"javax.security.auth.Destroyable.destroy:",{0:"parameter"}),"caller":"helper"}]
            edges = [{"source":n,"target":n+1} for n in range(1,6)] + [
                     {"source":10,"target":11},{"source":11,"target":12}]
            if conditional:edges.append({"source":10,"target":12})
            for edge in edges:
                edge.update(file="Example.java",method="helper" if edge["source"] >= 10 else "example")
            graph = {"calls":calls,"methods":[
                {"file":"Example.java","fullName":"example","cfgEntries":[1]},
                {"file":"Example.java","fullName":"helper","cfgEntries":[10]}],
                "parameters":[{"method":"helper","name":"parameter","index":1}],
                "callEdges":[{"callId":5,"callee":"helper"}],"cfgEdges":edges}
            _, key = self.result(graph,rule)
            self.assertEqual(conditional,"DESTROY" in key["missingStages"])

    def test_pkcs11_wrap_length_query_is_not_a_backup(self):
        rule = json.loads((ROOT / "c-cpp-analyzer/rules/data_protection/key_lifecycle.flow.json").read_text(encoding="utf8"))
        for buffer in ("NULL", "(unsigned char *)0", "absent"):
            calls = [call(2,"C_GenerateKey",{1:"session",5:"&key"}),
                     call(3,"<operator>.assignment",{1:"absent",2:"NULL"}),
                     call(4,"C_EncryptInit",{1:"session",3:"key"}),
                     call(5,"C_WrapKey",{1:"session",4:"key",5:buffer})]
            graph = {"calls":calls,"methods":[{"file":"Example.java","fullName":"example","cfgEntries":[1]}],
                     "cfgEdges":[{"source":n,"target":n+1} for n in range(1,6)]}
            _, key = self.result(graph,rule)
            self.assertIn("BACKUP",key["missingStages"])

    def result(self, graph, rule):
        result = analyze_security_flows(graph, [rule])
        rows = result["stats"]["keyLifecycleEvidence"]
        return result, next(row for row in rows if row["line"] == 2)

    def test_all_six_stages_and_backup_lineage(self):
        graph, rule = azure_graph()
        result, key = self.result(graph, rule)
        self.assertEqual([], key["missingStages"])
        self.assertEqual("SOURCE_EVENTS_COMPLETE", key["assessment"])
        self.assertFalse(result["findings"])

    def test_optional_rotation_branch_leaves_a_gap(self):
        graph, rule = azure_graph()
        graph["cfgEdges"].append({"source": 10, "target": 12})
        _, key = self.result(graph, rule)
        self.assertEqual(["ROTATE"], key["missingStages"])

    def test_rotation_of_other_key_does_not_cover_this_key(self):
        graph, rule = azure_graph()
        next(c for c in graph["calls"] if c["line"] == 11)["arguments"][1]["code"] = '"key-b"'
        _, key = self.result(graph, rule)
        self.assertEqual(["ROTATE"], key["missingStages"])

    def test_rotation_of_other_client_does_not_cover_this_key(self):
        graph, rule = azure_graph()
        next(c for c in graph["calls"] if c["line"] == 11)["arguments"][0]["code"] = "otherVault"
        _, key = self.result(graph, rule)
        self.assertEqual(["ROTATE"], key["missingStages"])

    def test_restore_reopens_the_key_and_requires_new_retirement(self):
        graph, rule = azure_graph()
        graph["cfgEdges"] = [e for e in graph["cfgEdges"] if e["source"] < 14]
        _, key = self.result(graph, rule)
        self.assertEqual(["DESTROY"], key["missingStages"])

    def test_purge_without_delete_is_an_invalid_transition(self):
        graph, rule = azure_graph()
        graph["calls"] = [c for c in graph["calls"] if c["line"] != 12]
        result, key = self.result(graph, rule)
        self.assertEqual("INVALID_TRANSITION", key["assessment"])
        self.assertTrue(any(f["ruleId"].endswith("INVALID-TRANSITION") for f in result["findings"]))

    def test_unknown_backup_cannot_establish_restore_of_known_key(self):
        graph, rule = azure_graph()
        next(c for c in graph["calls"] if c["line"] == 14)["arguments"][1]["code"] = "externalBackup"
        _, key = self.result(graph, rule)
        self.assertIn("RESTORE", key["missingStages"])

    def test_missing_all_management_stages_are_reported_once_per_key(self):
        graph, rule = azure_graph()
        graph["cfgEdges"] = [e for e in graph["cfgEdges"] if e["source"] < 8]
        result, key = self.result(graph, rule)
        self.assertEqual(["BACKUP", "DESTROY", "RESTORE", "ROTATE"], key["missingStages"])
        self.assertEqual(1, sum(f["ruleId"].endswith("LIFECYCLE-GAPS") for f in result["findings"]))

    def test_newly_instantiated_client_with_same_name_is_not_same_vault(self):
        graph, rule = azure_graph()
        # Rebinding the same variable changes the client identity for later events.
        graph["calls"].append(call(18, "<operator>.assignment", {1: "client", 2: "newClient()"}))
        graph["cfgEdges"] = [e for e in graph["cfgEdges"] if e["source"] != 10]
        graph["cfgEdges"].extend([{"source": 10, "target": 18}, {"source": 18, "target": 11}])
        _, key = self.result(graph, rule)
        self.assertIn("ROTATE", key["missingStages"])


if __name__ == "__main__":
    unittest.main()
