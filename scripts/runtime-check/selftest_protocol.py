"""Checker adjudication controls; never counted as product-feature evidence."""
import contextlib
import importlib.util
import io
import json
import os
import types
from unittest.mock import patch

from common import ROOT, check, emit


def main():
    path = ROOT / ".agents/skills/runtime-check/scripts/runtime_check.py"
    spec = importlib.util.spec_from_file_location("project_runtime_helper", path)
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    controls = []
    for expected, actual, status, code in [(1, 1, "PASS", 0), (1, 0, "FAIL", 1)]:
        stream = io.StringIO()
        with contextlib.redirect_stdout(stream):
            result = emit([check("F-0001", "protocol control only", expected, actual)])
        parsed, checks, _ = helper.parse_payload(stream.getvalue(), result, ["F-0001"])
        assert (parsed, result) == (status, code)
        assert checks[0]["expected"] == expected and checks[0]["actual"] == actual
        controls.append({"control": f"comparison {expected} vs {actual}", "observed_status": parsed, "exit_code": result})
    for raw, code in [("not-json", 0), (json.dumps({"status":"PASS", "checks":[]}), 0),
                      (json.dumps({"status":"PASS", "checks":[check("F-0001","control",1,1)]}), 1)]:
        try:
            helper.parse_payload(raw, code, ["F-0001"])
        except ValueError:
            controls.append({"control": "invalid payload/empty PASS/code mismatch", "rejected": True})
        else:
            raise AssertionError("invalid protocol accepted")
    code, data = helper.run_checker(ROOT, "docs/runtime-check/index.json", "C-0001", False)
    assert code == 2 and data["status"] == "UNVERIFIED" and not data["executed"]
    controls.append({"control":"actual missing-authorization guard", "result":data})
    # Simulate ONLY helper platform selection. This is NOT a Windows runtime test.
    with patch.object(helper, "os", types.SimpleNamespace(name="nt", environ=os.environ)), \
         patch.object(helper, "execute", side_effect=AssertionError("Windows must not launch")):
        code, data = helper.run_checker(ROOT, "docs/runtime-check/index.json", "C-0001", True)
    assert code == 2 and data["status"] == "UNVERIFIED" and not data["executed"]
    controls.append({"control":"simulated Windows helper guard; no Windows machine used", "result":data})
    print(json.dumps({"protocol_controls_passed":len(controls), "controls":controls}, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
