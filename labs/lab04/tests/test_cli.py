import json
from pathlib import Path
from unittest.mock import Mock

import pytest
import requests

from labs.lab04 import api_client, main

CVE = "CVE-2099-10001"
SAMPLE_PATH = Path(__file__).resolve().parents[1] / "data" / "nvd_sample.json"


@pytest.fixture(autouse=True)
def variant_two(monkeypatch):
    monkeypatch.setattr(main, "VARIANT_NUMBER", 2)


@pytest.fixture
def no_network(monkeypatch):
    fake = Mock(side_effect=AssertionError("network must not be used"))
    monkeypatch.setattr(api_client.requests, "get", fake)
    return fake


def run(capsys, argv):
    code = main.main(argv)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


# --- локальний режим ---------------------------------------------------------------


def test_local_run_prints_only_json(capsys, no_network):
    code, out, err = run(capsys, ["--cve", CVE, "--input", str(SAMPLE_PATH)])
    assert code == 0
    assert err == ""
    report = json.loads(out)
    assert report["decision"] == "review"
    assert report["variant"] == 2
    assert report["rule"] == {
        "threshold": 8.0,
        "field": "attackComplexity",
        "expected": "LOW",
    }
    no_network.assert_not_called()


def test_local_run_with_mismatching_cve_is_data_error(capsys, no_network):
    code, out, err = run(
        capsys, ["--cve", "CVE-2099-99999", "--input", str(SAMPLE_PATH)]
    )
    assert code == 1
    assert out == ""
    assert "invalid data" in err


def test_local_not_found_is_success(capsys, tmp_path):
    path = tmp_path / "empty.json"
    path.write_text(json.dumps({"vulnerabilities": []}), encoding="utf-8")
    code, out, _ = run(capsys, ["--cve", CVE, "--input", str(path)])
    assert code == 0
    assert json.loads(out)["decision"] == "not_found"


def test_non_ascii_description_is_not_escaped(capsys, tmp_path):
    payload = json.loads(SAMPLE_PATH.read_text(encoding="utf-8"))
    payload["vulnerabilities"][0]["cve"]["descriptions"][0]["value"] = "Опис ✓"
    path = tmp_path / "ua.json"
    path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    code, out, _ = run(capsys, ["--cve", CVE, "--input", str(path)])
    assert code == 0
    assert "Опис ✓" in out


def test_invalid_json_file(capsys, tmp_path):
    path = tmp_path / "bad.json"
    path.write_text("{not json", encoding="utf-8")
    code, out, err = run(capsys, ["--cve", CVE, "--input", str(path)])
    assert (code, out) == (1, "")
    assert "not valid" in err
    assert "Traceback" not in err


def test_non_utf8_file(capsys, tmp_path):
    path = tmp_path / "latin.json"
    path.write_bytes(b"\xff\xfe\x00")
    code, out, err = run(capsys, ["--cve", CVE, "--input", str(path)])
    assert (code, out) == (1, "")
    assert "not valid" in err


def test_missing_file(capsys, tmp_path):
    code, out, err = run(capsys, ["--cve", CVE, "--input", str(tmp_path / "no.json")])
    assert (code, out) == (1, "")
    assert "cannot read input file" in err


def test_load_response_reads_utf8(tmp_path):
    path = tmp_path / "data.json"
    path.write_text('{"a": "ї"}', encoding="utf-8")
    assert main.load_response(path) == {"a": "ї"}


# --- аргументи та варіант ----------------------------------------------------------


@pytest.mark.parametrize(
    "argv",
    [
        [],
        ["--input", "x.json"],
        ["--cve", "cve-2021-44228"],
        ["--cve", "CVE-2021-123"],
        ["--cve", "CVE-21-1234"],
        ["--cve", "CVE-2021-44228 "],
        ["--cve", "CVE-2021-44228\n"],
        ["--cve", "xCVE-2021-44228"],
        ["--cve", "CVE-2021-٤٤٢٢٨"],
        ["--cve", CVE, "--unknown"],
    ],
)
def test_bad_arguments_exit_2(argv):
    with pytest.raises(SystemExit) as info:
        main.main(argv)
    assert info.value.code == 2


@pytest.mark.parametrize("cve", ["CVE-2021-44228", "CVE-1999-0001", "CVE-2099-1234567"])
def test_valid_cve_formats_are_accepted(capsys, tmp_path, cve):
    path = tmp_path / "empty.json"
    path.write_text('{"vulnerabilities": []}', encoding="utf-8")
    code, _, _ = run(capsys, ["--cve", cve, "--input", str(path)])
    assert code == 0


@pytest.mark.parametrize("bad", [0, 16, 17, True, "2", 2.0, None])
def test_invalid_variant_returns_2(monkeypatch, capsys, bad):
    monkeypatch.setattr(main, "VARIANT_NUMBER", bad)
    code, out, err = run(capsys, ["--cve", CVE, "--input", str(SAMPLE_PATH)])
    assert (code, out) == (2, "")
    assert "VARIANT_NUMBER" in err


def test_other_variant_changes_rule(monkeypatch, capsys):
    monkeypatch.setattr(main, "VARIANT_NUMBER", 8)
    code, out, _ = run(capsys, ["--cve", CVE, "--input", str(SAMPLE_PATH)])
    assert code == 0
    assert json.loads(out)["decision"] == "other"


# --- мережевий режим (fetch_response підмінено) ------------------------------------


def test_network_mode_uses_fetch_response(monkeypatch, capsys):
    payload = json.loads(SAMPLE_PATH.read_text(encoding="utf-8"))
    fake = Mock(return_value=payload)
    monkeypatch.setattr(main.api_client, "fetch_response", fake)
    code, out, _ = run(capsys, ["--cve", CVE])
    assert code == 0
    fake.assert_called_once_with(CVE)
    assert json.loads(out)["decision"] == "review"


def http_error(status):
    response = Mock(spec=requests.Response)
    response.status_code = status
    return requests.exceptions.HTTPError("secret body text", response=response)


@pytest.mark.parametrize(
    "error, text",
    [
        (requests.exceptions.ConnectTimeout("secret"), "timed out"),
        (requests.exceptions.ReadTimeout("secret"), "timed out"),
        (requests.exceptions.ConnectionError("secret"), "cannot connect"),
        (http_error(404), "status 404"),
        (http_error(503), "status 503"),
        (api_client.UnexpectedStatusError(302), "unexpected status 302"),
        (requests.exceptions.JSONDecodeError("secret", "{", 1), "not valid JSON"),
        (requests.exceptions.TooManyRedirects("secret"), "request to NVD failed"),
    ],
)
def test_fetch_errors_give_code_1(monkeypatch, capsys, error, text):
    monkeypatch.setattr(main.api_client, "fetch_response", Mock(side_effect=error))
    code, out, err = run(capsys, ["--cve", CVE])
    assert (code, out) == (1, "")
    assert text in err
    assert "secret" not in err
    assert "Traceback" not in err


def test_http_404_is_not_not_found(monkeypatch, capsys):
    monkeypatch.setattr(
        main.api_client, "fetch_response", Mock(side_effect=http_error(404))
    )
    code, out, _ = run(capsys, ["--cve", CVE])
    assert code == 1
    assert "not_found" not in out


def test_api_key_never_printed(monkeypatch, capsys):
    monkeypatch.setenv("NVD_API_KEY", "fake-key-do-not-print")
    monkeypatch.setattr(
        main.api_client,
        "fetch_response",
        Mock(side_effect=requests.exceptions.ConnectionError("fake-key-do-not-print")),
    )
    code, out, err = run(capsys, ["--cve", CVE])
    assert code == 1
    assert "fake-key-do-not-print" not in out + err
