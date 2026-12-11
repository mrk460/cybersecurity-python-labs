"""Перевірка відповіді NVD та правило аналізу за варіантом."""

import math
from typing import Any

# Варіант -> (поріг, поле cvssData, очікуване значення).
RULES: dict[int, tuple[float, str, str]] = {
    1: (7.0, "attackVector", "NETWORK"),
    2: (8.0, "attackComplexity", "LOW"),
    3: (7.0, "privilegesRequired", "NONE"),
    4: (8.0, "userInteraction", "NONE"),
    5: (7.0, "confidentialityImpact", "HIGH"),
    6: (7.0, "integrityImpact", "HIGH"),
    7: (7.0, "availabilityImpact", "HIGH"),
    8: (9.0, "scope", "CHANGED"),
    9: (5.0, "attackVector", "LOCAL"),
    10: (6.0, "privilegesRequired", "LOW"),
    11: (6.0, "userInteraction", "REQUIRED"),
    12: (6.0, "confidentialityImpact", "LOW"),
    13: (6.0, "integrityImpact", "LOW"),
    14: (6.0, "availabilityImpact", "LOW"),
    15: (8.0, "attackComplexity", "HIGH"),
}

ALLOWED_VALUES: dict[str, frozenset[str]] = {
    "attackVector": frozenset({"NETWORK", "ADJACENT_NETWORK", "LOCAL", "PHYSICAL"}),
    "attackComplexity": frozenset({"LOW", "HIGH"}),
    "privilegesRequired": frozenset({"NONE", "LOW", "HIGH"}),
    "userInteraction": frozenset({"NONE", "REQUIRED"}),
    "scope": frozenset({"UNCHANGED", "CHANGED"}),
    "confidentialityImpact": frozenset({"NONE", "LOW", "HIGH"}),
    "integrityImpact": frozenset({"NONE", "LOW", "HIGH"}),
    "availabilityImpact": frozenset({"NONE", "LOW", "HIGH"}),
}


def _is_valid_variant(variant: Any) -> bool:
    return (
        isinstance(variant, int) and not isinstance(variant, bool) and variant in RULES
    )


def _optional_string(container: dict[str, Any], key: str, where: str) -> str | None:
    """Повертає None, якщо ключа немає; інакше вимагає непорожній рядок."""
    if key not in container:
        return None
    value = container[key]
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{where}.{key} must be a non-empty string")
    return value


def _english_description(cve: dict[str, Any]) -> str | None:
    if "descriptions" not in cve:
        return None
    descriptions = cve["descriptions"]
    if not isinstance(descriptions, list):
        raise ValueError("cve.descriptions must be a list")
    chosen: str | None = None
    for item in descriptions:
        if not isinstance(item, dict):
            raise ValueError("cve.descriptions items must be objects")
        lang, value = item.get("lang"), item.get("value")
        if not isinstance(lang, str) or not isinstance(value, str):
            raise ValueError("description lang and value must be strings")
        if chosen is None and lang == "en" and value.strip():
            chosen = value
    return chosen


def _select_metric(cve: dict[str, Any]) -> dict[str, Any] | None:
    """Вибирає перший Primary-елемент cvssMetricV31 або перший елемент."""
    metrics = cve.get("metrics")
    if "metrics" in cve and not isinstance(metrics, dict):
        raise ValueError("cve.metrics must be an object")
    if metrics is None or "cvssMetricV31" not in metrics:
        return None
    items = metrics["cvssMetricV31"]
    if not isinstance(items, list):
        raise ValueError("cve.metrics.cvssMetricV31 must be a list")
    if not items:
        return None
    if not all(isinstance(item, dict) for item in items):
        raise ValueError("cvssMetricV31 items must be objects")
    for item in items:
        if item.get("type") == "Primary":
            return item
    return items[0]


def _score_data(metric: dict[str, Any]) -> dict[str, Any]:
    """Перевіряє вибрану оцінку й повертає частину запису з даними оцінки."""
    cvss_data = metric.get("cvssData")
    if not isinstance(cvss_data, dict):
        raise ValueError("cvssData must be an object")
    score = cvss_data.get("baseScore")
    if (
        isinstance(score, bool)
        or not isinstance(score, int | float)
        or not math.isfinite(score)
        or not 0 <= score <= 10
    ):
        raise ValueError("baseScore must be a finite number from 0 to 10")
    version = _optional_string(cvss_data, "version", "cvssData")
    if version is not None and version != "3.1":
        raise ValueError("cvssData.version must be '3.1'")
    return {
        "cvss_version": version,
        "score": score,
        "score_source": _optional_string(metric, "source", "metric"),
        "vector": _optional_string(cvss_data, "vectorString", "cvssData"),
        "cvss_data": dict(cvss_data),
    }


def extract_record(payload: Any, cve_id: str) -> dict[str, Any] | None:
    """Перевіряє відповідь NVD і повертає внутрішній запис або None.

    Запис (dict) має ключі:
      vuln_status: str | None   -- статус NVD;
      description: str | None   -- перший непорожній англійський опис;
      cvss_version, score, score_source, vector: значення вибраної оцінки
          CVSS v3.1 або None, якщо оцінки немає (або статус Rejected / відсутній);
      cvss_data: dict | None    -- поверхова копія cvssData вибраної оцінки.
    None означає, що запис не знайдено. payload не змінюється.
    Порушення контракту -> ValueError.
    """
    if not isinstance(payload, dict):
        raise ValueError("response must be an object")
    vulnerabilities = payload.get("vulnerabilities")
    if not isinstance(vulnerabilities, list):
        raise ValueError("vulnerabilities must be a list")
    if len(vulnerabilities) > 1:
        raise ValueError("expected at most one vulnerability")
    if not vulnerabilities:
        return None
    item = vulnerabilities[0]
    if not isinstance(item, dict) or not isinstance(item.get("cve"), dict):
        raise ValueError("vulnerability item must contain a 'cve' object")
    cve = item["cve"]
    if cve.get("id") != cve_id:
        raise ValueError("cve.id does not match the requested identifier")

    record: dict[str, Any] = {
        "vuln_status": _optional_string(cve, "vulnStatus", "cve"),
        "description": _english_description(cve),
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "cvss_data": None,
    }
    if record["vuln_status"] in (None, "Rejected"):
        return record
    metric = _select_metric(cve)
    if metric is not None:
        record.update(_score_data(metric))
    return record


def build_report(
    record: dict[str, Any] | None, cve_id: str, variant: int
) -> dict[str, Any]:
    """Застосовує правило варіанта до запису й повертає словник звіту.

    Порядок станів: not_found, rejected, insufficient_data, review, other.
    Некоректне наявне поле варіанта -> ValueError.
    """
    if not _is_valid_variant(variant):
        raise ValueError("variant must be an integer from 1 to 15")
    threshold, field, expected = RULES[variant]
    report: dict[str, Any] = {
        "cve_id": cve_id,
        "variant": variant,
        "description": None,
        "vuln_status": None,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "rule": {"threshold": threshold, "field": field, "expected": expected},
        "observed": None,
        "decision": "not_found",
    }
    if record is None:
        return report

    report["description"] = record["description"]
    status = record["vuln_status"]
    report["vuln_status"] = status
    if status == "Rejected":
        report["decision"] = "rejected"
        return report
    if status is None:
        report["decision"] = "insufficient_data"
        return report

    cvss_data = record["cvss_data"]
    if cvss_data is None:
        report["decision"] = "insufficient_data"
        return report
    for key in ("cvss_version", "score", "score_source", "vector"):
        report[key] = record[key]
    if field not in cvss_data:
        report["decision"] = "insufficient_data"
        return report
    observed = cvss_data[field]
    if not isinstance(observed, str) or observed not in ALLOWED_VALUES[field]:
        raise ValueError(f"cvssData.{field} has an invalid value")
    report["observed"] = observed
    matches = record["score"] >= threshold and observed == expected
    report["decision"] = "review" if matches else "other"
    return report
