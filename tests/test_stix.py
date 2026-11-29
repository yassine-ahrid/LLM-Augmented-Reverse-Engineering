import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from export.stix_export import generate_stix_bundle


def test_stix_bundle_structure():
    iocs = {
        "ips": ["192.168.1.1"],
        "domains": ["malware.test"],
        "registry_keys": ["HKCU\\Software\\Run"]
    }
    mitre = [{"id": "T1071", "technique": "C2 Communication"}]
    analysis = {"summary": "Sample test"}

    bundle = generate_stix_bundle(iocs, mitre, analysis)

    assert bundle["type"] == "bundle"
    assert bundle["id"].startswith("bundle--")
    assert len(bundle["objects"]) >= 4

    types = {obj["type"] for obj in bundle["objects"]}
    assert "malware" in types
    assert "indicator" in types
    assert "attack-pattern" in types


def test_registry_key_pattern_escapes_apostrophe():
    iocs = {"registry_keys": [r"HKCU\Software\Analyst's Tools"]}
    bundle = generate_stix_bundle(iocs, [], {})
    indicator = next(obj for obj in bundle["objects"] if obj["type"] == "indicator")

    assert indicator["pattern"] == r"[windows-registry-key:key = 'HKCU\\Software\\Analyst\'s Tools']"
