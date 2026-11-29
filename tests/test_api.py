import sys
from pathlib import Path
from fastapi.testclient import TestClient

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from api import main as api_main

client = TestClient(api_main.app)


def test_health_endpoint(monkeypatch):
    monkeypatch.setattr(api_main, "check_ollama_alive", lambda: False)
    response = client.get("/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "healthy"
    assert "version" in data
    assert data["ollama_connected"] is False


def test_samples_endpoint():
    response = client.get("/samples")
    assert response.status_code == 200
    data = response.json()
    assert "samples" in data
    assert data["count"] >= 1


def test_analyze_endpoint(monkeypatch):
    def unexpected_ollama_call(*args, **kwargs):
        raise AssertionError("skip_llm must avoid all Ollama calls")

    monkeypatch.setattr(api_main, "check_ollama_alive", unexpected_ollama_call)
    monkeypatch.setattr(api_main, "query_ollama", unexpected_ollama_call)
    payload = {
        "code": 'void malware() { char *ip = "192.168.1.50"; char *dom = "c2.threat.test"; }',
        "skip_llm": True
    }
    response = client.post("/analyze", json=payload)
    assert response.status_code == 200
    data = response.json()
    
    assert "iocs" in data
    assert "192.168.1.50" in data["iocs"]["ip_addresses"]
    assert "c2.threat.test" in data["iocs"]["domains"]
    assert "mitre_mapping" in data
    assert data["llm_analysis"]["ollama_online"] is False
    assert "stix_bundle" in data
    assert data["stix_bundle"]["type"] == "bundle"
