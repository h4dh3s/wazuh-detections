import sys, subprocess
import xml.etree.ElementTree as ET
from pathlib import Path
import yaml

ROOT = Path(__file__).resolve().parent.parent
errors, ids = [], {}
for f in sorted((ROOT / "rules").glob("*.xml")):
    try:
        root = ET.parse(f).getroot()
    except ET.ParseError as e:
        errors.append("%s: XML error %s" % (f.name, e)); continue
    for r in root.iter("rule"):
        rid = int(r.get("id"))
        if rid in ids: errors.append("duplicate rule id %d" % rid)
        ids[rid] = f.name
        if r.find("mitre/id") is None: errors.append("%d: missing mitre id" % rid)
        if not (100100 <= rid <= 100199): errors.append("%d: outside reserved range 100100-100199" % rid)
        if not list(ROOT.glob("docs/%d-*.md" % rid)): errors.append("%d: missing docs" % rid)
        if not list(ROOT.glob("sigma/*/%d-*.yml" % rid)): errors.append("%d: missing sigma" % rid)
for y in ROOT.glob("sigma/*/*.yml"):
    d = yaml.safe_load(y.read_text())
    for k in ("title", "id", "logsource", "detection", "tags"):
        if k not in d: errors.append("%s: missing %s" % (y.name, k))
t = subprocess.run([sys.executable, str(ROOT / "tests" / "test_rules.py")], capture_output=True, text=True)
if t.returncode != 0:
    errors.append("logic tests failed:\n" + t.stderr[-1500:])
print("rules: %d" % len(ids))
validated = [i for i in ids if (ROOT / "evidence" / str(i) / "logtest.txt").exists() and (ROOT / "evidence" / str(i) / "alert.json").exists()]
print("validated in Wazuh (evidence present): %d/%d" % (len(validated), len(ids)))
for e in errors: print("ERROR:", e)
sys.exit(1 if errors else 0)
