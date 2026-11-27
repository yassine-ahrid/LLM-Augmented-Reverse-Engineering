import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from mitre.mapper import map_mitre


def test_mitre_mapping():
    code = 'RegSetValue(hKey, "Run", ...); connect(sock, ...);'
    mappings = map_mitre(code)
    tech_ids = {m["id"] for m in mappings}

    # Should detect persistence and network API
    assert "T1112" in tech_ids or "T1547.001" in tech_ids
    assert "T1095" in tech_ids
