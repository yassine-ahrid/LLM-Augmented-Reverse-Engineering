import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from verification.verifier import verify_llm_iocs


def test_anti_hallucination_blocks_fake_ioc():
    raw_code = 'char *real_ip = "10.0.0.1";'
    deterministic = {"ips": ["10.0.0.1"], "domains": [], "registry_keys": []}
    
    # LLM hallucinates an IP that does not exist in raw code or deterministic output
    llm_iocs = {
        "ips": ["10.0.0.1", "172.16.254.1"],
        "domains": ["fake-malware.com"],
        "registry_keys": []
    }

    result = verify_llm_iocs(llm_iocs, raw_code, deterministic)

    assert "10.0.0.1" in result["verified"]["ips"]
    assert "172.16.254.1" in result["hallucinated"]["ips"]
    assert "fake-malware.com" in result["hallucinated"]["domains"]
    assert len(result["hallucination_flags"]) == 2
