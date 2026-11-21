"""Автоматизовані тести для клієнта NVD API, аналізу (Варіант 4) та CLI."""

import copy
import json
from pathlib import Path
from unittest.mock import Mock

import pytest
import requests

from labs.lab04 import analysis, api_client, main

SAMPLE_PATH = Path(__file__).resolve().parents[1] / "data" / "nvd_sample.json"


@pytest.fixture
def sample_payload() -> dict:
    """Повертає свіжу копію синтетичної відповіді NVD для кожного тесту."""
    data = json.loads(SAMPLE_PATH.read_text(encoding="utf-8"))
    return copy.deepcopy(data)


# --- Тести аналізу (Варіант 4: score >= 8.0 та userInteraction == "NONE") ---


@pytest.mark.parametrize(
    ("score", "user_interaction", "expected_decision"),
    [
        (7.9, "NONE", "other"),  # нижче порога 8.0 за відповідної ознаки
        (8.0, "NONE", "review"),  # рівно на порозі 8.0 за відповідної ознаки
        (8.1, "NONE", "review"),  # вище порога 8.0 за відповідної ознаки
        (9.8, "REQUIRED", "other"),  # висока оцінка, але невідповідна ознака
    ],
)
def test_variant_4_rule_thresholds_and_feature(
    sample_payload: dict,
    score: float,
    user_interaction: str,
    expected_decision: str,
) -> None:
    cvss = sample_payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0][
        "cvssData"
    ]
    cvss["baseScore"] = score
    cvss["userInteraction"] = user_interaction

    record = analysis.extract_record(sample_payload, "CVE-2099-10001")
    report = analysis.build_report(record, "CVE-2099-10001", 4)

    assert report["decision"] == expected_decision
    assert report["observed"] == user_interaction
    assert report["score"] == score


def test_not_found_record() -> None:
    payload = {"vulnerabilities": []}
    record = analysis.extract_record(payload, "CVE-2099-99999")
    report = analysis.build_report(record, "CVE-2099-99999", 4)

    assert record is None
    assert report["decision"] == "not_found"
    assert report["score"] is None
    assert report["observed"] is None
    assert report["rule"] == {
        "threshold": 8.0,
        "field": "userInteraction",
        "expected": "NONE",
    }


def test_rejected_record_ignores_high_score(sample_payload: dict) -> None:
    sample_payload["vulnerabilities"][0]["cve"]["vulnStatus"] = "Rejected"
    record = analysis.extract_record(sample_payload, "CVE-2099-10001")
    report = analysis.build_report(record, "CVE-2099-10001", 4)

    assert report["decision"] == "rejected"
    assert report["vuln_status"] == "Rejected"
    assert report["score"] is None
    assert report["observed"] is None


def test_missing_cvss_or_target_field_gives_insufficient_data(
    sample_payload: dict,
) -> None:
    # Видаляємо поле варіанта userInteraction
    cvss = sample_payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0][
        "cvssData"
    ]
    del cvss["userInteraction"]

    record = analysis.extract_record(sample_payload, "CVE-2099-10001")
    report = analysis.build_report(record, "CVE-2099-10001", 4)
    assert report["decision"] == "insufficient_data"

    # Видаляємо весь блок metrics
    del sample_payload["vulnerabilities"][0]["cve"]["metrics"]
    record_no_metrics = analysis.extract_record(sample_payload, "CVE-2099-10001")
    report_no_metrics = analysis.build_report(record_no_metrics, "CVE-2099-10001", 4)
    assert report_no_metrics["decision"] == "insufficient_data"


@pytest.mark.parametrize("bad_value", [None, 123, "INVALID_ENUM", True])
def test_invalid_target_field_raises_value_error(
    sample_payload: dict, bad_value: object
) -> None:
    cvss = sample_payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0][
        "cvssData"
    ]
    cvss["userInteraction"] = bad_value

    record = analysis.extract_record(sample_payload, "CVE-2099-10001")
    with pytest.raises(ValueError):
        analysis.build_report(record, "CVE-2099-10001", 4)


def test_primary_metric_has_priority_over_secondary(sample_payload: dict) -> None:
    primary_metric = sample_payload["vulnerabilities"][0]["cve"]["metrics"][
        "cvssMetricV31"
    ][0]
    secondary_metric = copy.deepcopy(primary_metric)
    secondary_metric["type"] = "Secondary"
    secondary_metric["source"] = "secondary@example.invalid"
    secondary_metric["cvssData"]["baseScore"] = 2.0
    secondary_metric["cvssData"]["userInteraction"] = "REQUIRED"

    # Ставимо Secondary першим, а Primary другим
    sample_payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"] = [
        secondary_metric,
        primary_metric,
    ]

    record = analysis.extract_record(sample_payload, "CVE-2099-10001")
    report = analysis.build_report(record, "CVE-2099-10001", 4)

    assert report["score_source"] == "nvd@nist.gov"
    assert report["score"] == 9.8
    assert report["decision"] == "review"


def test_first_metric_selected_when_no_primary(sample_payload: dict) -> None:
    first = sample_payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0]
    first["type"] = "Secondary"
    first["source"] = "first@example.invalid"
    first["cvssData"]["baseScore"] = 5.0

    second = copy.deepcopy(first)
    second["source"] = "second@example.invalid"
    second["cvssData"]["baseScore"] = 9.5

    sample_payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"] = [
        first,
        second,
    ]

    record = analysis.extract_record(sample_payload, "CVE-2099-10001")
    report = analysis.build_report(record, "CVE-2099-10001", 4)

    assert report["score_source"] == "first@example.invalid"
    assert report["score"] == 5.0
    assert report["decision"] == "other"


# --- Тести HTTP-клієнта ---


def test_build_headers_with_and_without_key(monkeypatch: pytest.MonkeyPatch) -> None:
    assert api_client.build_headers() == {"Accept": "application/json"}

    monkeypatch.setenv("NVD_API_KEY", "   ")
    assert api_client.build_headers() == {"Accept": "application/json"}

    monkeypatch.setenv("NVD_API_KEY", "  fake-secret-key-123  ")
    assert api_client.build_headers() == {
        "Accept": "application/json",
        "apiKey": "fake-secret-key-123",
    }


def test_fetch_response_success(monkeypatch: pytest.MonkeyPatch) -> None:
    payload = {"vulnerabilities": []}
    response = Mock(spec=requests.Response)
    response.status_code = 200
    response.json.return_value = payload

    fake_get = Mock(return_value=response)
    monkeypatch.setattr(api_client.requests, "get", fake_get)

    result = api_client.fetch_response("CVE-2099-10001")
    assert result == payload
    fake_get.assert_called_once_with(
        "https://services.nvd.nist.gov/rest/json/cves/2.0",
        params={"cveId": "CVE-2099-10001"},
        headers={"Accept": "application/json"},
        timeout=(3.05, 10),
        allow_redirects=False,
    )
    response.raise_for_status.assert_called_once_with()


def test_fetch_response_http_and_network_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Імітація HTTP 500 через side_effect у raise_for_status
    response = Mock(spec=requests.Response)
    response.status_code = 500
    http_err = requests.exceptions.HTTPError("Server error", response=response)
    response.raise_for_status.side_effect = http_err

    monkeypatch.setattr(api_client.requests, "get", Mock(return_value=response))
    with pytest.raises(api_client.ApiClientError, match="500"):
        api_client.fetch_response("CVE-2099-10001")

    # Імітація таймауту
    monkeypatch.setattr(
        api_client.requests,
        "get",
        Mock(side_effect=requests.exceptions.Timeout("Timed out")),
    )
    with pytest.raises(api_client.ApiClientError, match="час очікування"):
        api_client.fetch_response("CVE-2099-10001")


# --- Тести CLI (main.py) ---


def test_cli_local_file_success(capsys: pytest.CaptureFixture[str]) -> None:
    exit_code = main.main(["--cve", "CVE-2099-10001", "--input", str(SAMPLE_PATH)])
    captured = capsys.readouterr()

    assert exit_code == 0
    assert captured.err == ""
    data = json.loads(captured.out)
    assert data["cve_id"] == "CVE-2099-10001"
    assert data["variant"] == 4
    assert data["decision"] == "review"


def test_cli_missing_or_broken_file(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    missing = tmp_path / "does_not_exist.json"
    code_missing = main.main(["--cve", "CVE-2099-10001", "--input", str(missing)])
    err_missing = capsys.readouterr().err
    assert code_missing == 1
    assert "Не вдалося прочитати файл" in err_missing

    broken = tmp_path / "broken.json"
    broken.write_text("{not-valid-json", encoding="utf-8")
    code_broken = main.main(["--cve", "CVE-2099-10001", "--input", str(broken)])
    err_broken = capsys.readouterr().err
    assert code_broken == 1
    assert "некоректний JSON" in err_broken


def test_cli_invalid_cve_format(capsys: pytest.CaptureFixture[str]) -> None:
    code = main.main(["--cve", "cve-2021-44228", "--input", str(SAMPLE_PATH)])
    err = capsys.readouterr().err
    assert code == 2
    assert "CVE-YYYY-NNNN" in err
