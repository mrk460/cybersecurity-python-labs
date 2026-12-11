import copy
import json
from pathlib import Path

import pytest

SAMPLE_PATH = Path(__file__).resolve().parents[1] / "data" / "nvd_sample.json"


@pytest.fixture(autouse=True)
def isolated_environment(monkeypatch):
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    monkeypatch.delattr("requests.sessions.Session.request")


@pytest.fixture
def sample_payload():
    """Нова глибока копія синтетичної відповіді для кожного тесту."""
    with SAMPLE_PATH.open(encoding="utf-8") as file:
        return copy.deepcopy(json.load(file))


@pytest.fixture
def make_payload(sample_payload):
    """Будує відповідь на основі зразка зі змінами в cve та cvssData."""

    def build(*, score=9.8, cvss_overrides=None, cve_overrides=None, metrics=None):
        payload = sample_payload
        cve = payload["vulnerabilities"][0]["cve"]
        cvss_data = cve["metrics"]["cvssMetricV31"][0]["cvssData"]
        cvss_data["baseScore"] = score
        for key, value in (cvss_overrides or {}).items():
            if value is _REMOVE:
                cvss_data.pop(key, None)
            else:
                cvss_data[key] = value
        for key, value in (cve_overrides or {}).items():
            if value is _REMOVE:
                cve.pop(key, None)
            else:
                cve[key] = value
        if metrics is not None:
            cve["metrics"] = metrics
        return payload

    return build


_REMOVE = object()


@pytest.fixture
def remove():
    """Маркер видалення ключа для make_payload."""
    return _REMOVE
