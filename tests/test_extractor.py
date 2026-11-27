import sys
from pathlib import Path

# Add project root to path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from extractor.extractor import extract_from_code, extract


def test_plain_extraction():
    code = 'char *ip = "192.168.1.100"; char *host = "evil.com";'
    res = extract_from_code(code)
    assert "192.168.1.100" in res["ips"]
    assert "evil.com" in res["domains"]


def test_synthetic_sample_extraction():
    sample_file = PROJECT_ROOT / "synthetic_dataset" / "samples" / "sample_01_plain.c"
    if sample_file.exists():
        res = extract(str(sample_file))
        assert len(res["ips"]) > 0
        assert len(res["domains"]) > 0
