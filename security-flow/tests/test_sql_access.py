import sys
import tempfile
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from sql_access import analyze

class AccessTests(unittest.TestCase):
    def test_sql_source_and_retired_input(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root/"init.sql").write_text("""CREATE TABLE sys_role(id int,role_key text);
INSERT INTO sys_role VALUES (1,'operator'),(2,'auditor');
INSERT INTO sys_permission(id,code) VALUES (3,'key:delete'),(4,'*:*:*');
INSERT INTO role_permission(role_id,permission_id) VALUES (1,3),(2,4);
INSERT INTO user_role(user_id,role_id) VALUES (9,1),(9,2);
INSERT INTO role_conflict(role_id,conflicting_role_id) VALUES (2,1);
GRANT DELETE ON records TO PUBLIC;
CREATE ROLE elevated BYPASSRLS;
""",encoding="utf-8")
            (root/"App.java").write_text("""import org.apache.shiro.authz.annotation.RequiresPermissions;
@RequiresPermissions("key:delete") class App {
void verify(){ subject.isPermitted("key:delete"); }
}""",encoding="utf-8")
            result=analyze(root)
            self.assertEqual({(f["rule"],f["line"]) for f in result["findings"]},
                {("AC-SQL-WILDCARD",4),("AC-SQL-SEPARATION",5),("AC-SQL-PUBLIC",7),
                 ("AC-SQL-ELEVATED-ROLE",8),("AC-CODE-IGNORED",3)})
            self.assertTrue(any("operator" in e and "App.java:2" in e for e in result["evidence"]))
            (root/"security-assessment.json").write_text("{invalid",encoding="utf-8")
            self.assertEqual(result,analyze(root))
    def test_backend_only(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            (root/"service.py").write_text("""from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import AllowAny
@api_view(['DELETE'])
@permission_classes([AllowAny])
def edit(request):
    request.user.has_perm('accounts.delete')
    return request.user.has_perm('accounts.view')
""",encoding="utf-8")
            (root/"service.c").write_text("""void check(void) {
polkit_authorization_result_get_is_authorized(result);
if (polkit_authorization_result_get_is_authorized(result)) proceed();
}""",encoding="utf-8")
            result=analyze(root)
            self.assertEqual({(f["file"],f["line"]) for f in result["findings"]},
                             {("service.py",5),("service.py",6),("service.c",2)})
            self.assertEqual(result["files"],0)
            self.assertFalse(result["gaps"])
