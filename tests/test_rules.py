import re, sys, unittest, xml.etree.ElementTree as ET
sys.path.insert(0, __file__.rsplit("/", 2)[0] + "/tests")
from cases import CASES
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

def load_rules():
    rules = {}
    for f in (ROOT / "rules").glob("*.xml"):
        for r in ET.parse(f).getroot().iter("rule"):
            fields = [(x.get("name"), (x.text or ""), x.get("negate") == "yes") for x in r.findall("field")]
            rules[int(r.get("id"))] = fields
    return rules

def matches(fields, event):
    for name, rx, neg in fields:
        v = event.get(name)
        if v is None:
            return False
        ok = re.search(rx, str(v)) is not None
        if neg:
            ok = not ok
        if not ok:
            return False
    return True

class RuleLogic(unittest.TestCase):
    """Checks field/regex logic only. It does not exercise Wazuh decoders, if_sid chains or negate semantics."""
    def test_cases(self):
        rules = load_rules()
        for rid, ev, expected in CASES:
            with self.subTest(rule=rid, event=ev):
                self.assertEqual(matches(rules[rid], ev), expected)

if __name__ == "__main__":
    unittest.main()
