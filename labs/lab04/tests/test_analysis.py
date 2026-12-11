import copy

import pytest

from labs.lab04 import analysis

CVE = "CVE-2099-10001"
V = 2  # варіант 2: score >= 8.0 і attackComplexity == LOW


def decide(payload, variant=V):
    record = analysis.extract_record(payload, CVE)
    return analysis.build_report(record, CVE, variant)


def metric(score, source, kind, complexity="LOW"):
    return {
        "source": source,
        "type": kind,
        "cvssData": {
            "version": "3.1",
            "vectorString": f"CVSS:3.1/{source}",
            "attackComplexity": complexity,
            "baseScore": score,
        },
    }


# --- правило варіанта 2 -------------------------------------------------


@pytest.mark.parametrize(
    "score, complexity, expected",
    [
        (7.9, "LOW", "other"),  # нижче порога
        (8.0, "LOW", "review"),  # на порозі
        (8.1, "LOW", "review"),  # вище порога
        (10, "LOW", "review"),  # максимум, ціле число
        (9.8, "HIGH", "other"),  # висока оцінка, невідповідна ознака
        (0, "LOW", "other"),
    ],
)
def test_rule_boundary(make_payload, score, complexity, expected):
    payload = make_payload(score=score, cvss_overrides={"attackComplexity": complexity})
    assert decide(payload)["decision"] == expected


def test_sample_report_for_variant_2(sample_payload):
    report = decide(sample_payload)
    assert report == {
        "cve_id": CVE,
        "variant": 2,
        "description": "Synthetic vulnerability for offline API testing.",
        "vuln_status": "Analyzed",
        "cvss_version": "3.1",
        "score": 9.8,
        "score_source": "nvd@nist.gov",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "rule": {"threshold": 8.0, "field": "attackComplexity", "expected": "LOW"},
        "observed": "LOW",
        "decision": "review",
    }


@pytest.mark.parametrize(
    "variants, expected",
    [(range(1, 8), "review"), (range(8, 16), "other")],
)
def test_sample_decision_for_all_variants(sample_payload, variants, expected):
    for variant in variants:
        assert decide(copy.deepcopy(sample_payload), variant)["decision"] == expected


def test_rules_table_values():
    assert analysis.RULES[2] == (8.0, "attackComplexity", "LOW")
    assert analysis.RULES[8] == (9.0, "scope", "CHANGED")
    assert analysis.RULES[15] == (8.0, "attackComplexity", "HIGH")
    assert len(analysis.RULES) == 15


@pytest.mark.parametrize("variant", [0, 16, 17, True, "2", 2.0, None])
def test_build_report_rejects_bad_variant(variant):
    with pytest.raises(ValueError):
        analysis.build_report(None, CVE, variant)


# --- стани без оцінки ----------------------------------------------------


def test_not_found():
    report = decide({"vulnerabilities": []})
    assert report == {
        "cve_id": CVE,
        "variant": 2,
        "description": None,
        "vuln_status": None,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "rule": {"threshold": 8.0, "field": "attackComplexity", "expected": "LOW"},
        "observed": None,
        "decision": "not_found",
    }


def test_rejected_ignores_high_score(make_payload):
    report = decide(make_payload(cve_overrides={"vulnStatus": "Rejected"}))
    assert report["decision"] == "rejected"
    assert report["vuln_status"] == "Rejected"
    assert report["description"] == "Synthetic vulnerability for offline API testing."
    assert report["score"] is None
    assert report["observed"] is None


def test_rejected_does_not_validate_metrics(make_payload):
    payload = make_payload(
        cve_overrides={"vulnStatus": "Rejected"}, metrics={"cvssMetricV31": None}
    )
    assert decide(payload)["decision"] == "rejected"


def test_missing_status_is_insufficient_data(make_payload, remove):
    report = decide(make_payload(cve_overrides={"vulnStatus": remove}))
    assert report["decision"] == "insufficient_data"
    assert report["vuln_status"] is None
    assert report["score"] is None
    assert report["description"] is not None


@pytest.mark.parametrize(
    "metrics",
    [{}, {"cvssMetricV31": []}, {"cvssMetricV2": [{"cvssData": {"baseScore": 9}}]}],
)
def test_missing_scores_is_insufficient_data(make_payload, metrics):
    report = decide(make_payload(metrics=metrics))
    assert report["decision"] == "insufficient_data"
    assert report["score"] is None


def test_missing_metrics_key_is_insufficient_data(make_payload, remove):
    report = decide(make_payload(cve_overrides={"metrics": remove}))
    assert report["decision"] == "insufficient_data"


def test_missing_rule_field_is_insufficient_data(make_payload, remove):
    report = decide(make_payload(cvss_overrides={"attackComplexity": remove}))
    assert report["decision"] == "insufficient_data"
    assert report["score"] == 9.8
    assert report["observed"] is None


# --- помилки даних ---------------------------------------------------------


@pytest.mark.parametrize("bad", [None, 5, "", "  ", ["LOW"]])
def test_invalid_rule_field_type_raises(make_payload, bad):
    with pytest.raises(ValueError):
        decide(make_payload(cvss_overrides={"attackComplexity": bad}))


@pytest.mark.parametrize("bad", ["MEDIUM", "low", "NETWORK"])
def test_invalid_rule_field_value_raises(make_payload, bad):
    with pytest.raises(ValueError):
        decide(make_payload(cvss_overrides={"attackComplexity": bad}))


@pytest.mark.parametrize(
    "bad",
    ["9.8", True, False, None, float("nan"), float("inf"), -0.1, 10.1, [9.8]],
)
def test_invalid_base_score_raises(make_payload, bad):
    with pytest.raises(ValueError):
        decide(make_payload(score=bad))


def test_missing_base_score_raises(make_payload, remove):
    with pytest.raises(ValueError):
        decide(make_payload(cvss_overrides={"baseScore": remove}))


@pytest.mark.parametrize(
    "payload",
    [
        None,
        [],
        "text",
        {},
        {"vulnerabilities": None},
        {"vulnerabilities": {}},
        {"vulnerabilities": [{}, {}]},
        {"vulnerabilities": [None]},
        {"vulnerabilities": [{"cve": None}]},
        {"vulnerabilities": [{"cve": {"id": "CVE-2099-99999"}}]},
        {"vulnerabilities": [{"cve": {}}]},
    ],
)
def test_invalid_wrapper_raises(payload):
    with pytest.raises(ValueError):
        analysis.extract_record(payload, CVE)


@pytest.mark.parametrize(
    "overrides",
    [
        {"vulnStatus": None},
        {"vulnStatus": ""},
        {"vulnStatus": 3},
        {"descriptions": None},
        {"descriptions": "text"},
        {"descriptions": [None]},
        {"descriptions": [{"lang": "en"}]},
        {"descriptions": [{"lang": "en", "value": 1}]},
        {"metrics": None},
        {"metrics": []},
        {"metrics": {"cvssMetricV31": None}},
        {"metrics": {"cvssMetricV31": {}}},
        {"metrics": {"cvssMetricV31": ["x"]}},
        {"metrics": {"cvssMetricV31": [{"cvssData": None}]}},
        {"metrics": {"cvssMetricV31": [{}]}},
    ],
)
def test_invalid_structure_raises(make_payload, overrides):
    with pytest.raises(ValueError):
        decide(make_payload(cve_overrides=overrides))


@pytest.mark.parametrize(
    "cvss_overrides",
    [{"version": "3.0"}, {"version": 3.1}, {"version": None}, {"vectorString": ""}],
)
def test_invalid_optional_cvss_fields_raise(make_payload, cvss_overrides):
    with pytest.raises(ValueError):
        decide(make_payload(cvss_overrides=cvss_overrides))


def test_invalid_source_raises(make_payload):
    payload = make_payload()
    payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0]["source"] = 5
    with pytest.raises(ValueError):
        decide(payload)


def test_missing_optional_report_fields_become_none(make_payload, remove):
    payload = make_payload(cvss_overrides={"version": remove, "vectorString": remove})
    del payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0]["source"]
    report = decide(payload)
    assert report["cvss_version"] is None
    assert report["vector"] is None
    assert report["score_source"] is None
    assert report["decision"] == "review"


# --- вибір оцінки та опису --------------------------------------------------


def test_first_primary_wins_over_earlier_secondary(make_payload):
    items = [
        metric(9.0, "sec@example.invalid", "Secondary", "HIGH"),
        metric(8.5, "first@example.invalid", "Primary", "LOW"),
        metric(9.9, "second@example.invalid", "Primary", "HIGH"),
    ]
    report = decide(make_payload(metrics={"cvssMetricV31": items}))
    assert report["score"] == 8.5
    assert report["score_source"] == "first@example.invalid"
    assert report["decision"] == "review"


def test_first_item_used_when_no_primary(make_payload):
    items = [
        metric(8.2, "a@example.invalid", "Secondary", "LOW"),
        metric(3.0, "b@example.invalid", "Secondary", "HIGH"),
    ]
    report = decide(make_payload(metrics={"cvssMetricV31": items}))
    assert report["score_source"] == "a@example.invalid"
    assert report["score"] == 8.2


def test_rule_uses_field_of_the_same_selected_score(make_payload):
    # Висока оцінка Secondary з LOW не повинна поєднуватися з Primary HIGH.
    items = [
        metric(9.9, "sec@example.invalid", "Secondary", "LOW"),
        metric(9.0, "pri@example.invalid", "Primary", "HIGH"),
    ]
    report = decide(make_payload(metrics={"cvssMetricV31": items}))
    assert report["observed"] == "HIGH"
    assert report["decision"] == "other"


def test_first_non_empty_english_description(make_payload):
    descriptions = [
        {"lang": "es", "value": "Descripción"},
        {"lang": "en", "value": "   "},
        {"lang": "en", "value": "First English"},
        {"lang": "en", "value": "Second English"},
    ]
    report = decide(make_payload(cve_overrides={"descriptions": descriptions}))
    assert report["description"] == "First English"


def test_no_english_description_gives_none(make_payload, remove):
    descriptions = [{"lang": "es", "value": "Descripción"}]
    report = decide(make_payload(cve_overrides={"descriptions": descriptions}))
    assert report["description"] is None
    report = decide(make_payload(cve_overrides={"descriptions": remove}))
    assert report["description"] is None


# --- чистота функцій ----------------------------------------------------------


def test_payload_is_not_mutated(sample_payload):
    before = copy.deepcopy(sample_payload)
    record = analysis.extract_record(sample_payload, CVE)
    analysis.build_report(record, CVE, V)
    assert sample_payload == before
