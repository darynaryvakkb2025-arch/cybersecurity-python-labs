"""Валідація відповіді NVD та застосування правила аналізу за варіантом."""

import math
from typing import Any

VARIANT_RULES: dict[int, dict[str, Any]] = {
    1: {"threshold": 7.0, "field": "attackVector", "expected": "NETWORK"},
    2: {"threshold": 8.0, "field": "attackComplexity", "expected": "LOW"},
    3: {"threshold": 7.0, "field": "privilegesRequired", "expected": "NONE"},
    4: {"threshold": 8.0, "field": "userInteraction", "expected": "NONE"},
    5: {"threshold": 7.0, "field": "confidentialityImpact", "expected": "HIGH"},
    6: {"threshold": 7.0, "field": "integrityImpact", "expected": "HIGH"},
    7: {"threshold": 7.0, "field": "availabilityImpact", "expected": "HIGH"},
    8: {"threshold": 9.0, "field": "scope", "expected": "CHANGED"},
    9: {"threshold": 5.0, "field": "attackVector", "expected": "LOCAL"},
    10: {"threshold": 6.0, "field": "privilegesRequired", "expected": "LOW"},
    11: {"threshold": 6.0, "field": "userInteraction", "expected": "REQUIRED"},
    12: {"threshold": 6.0, "field": "confidentialityImpact", "expected": "LOW"},
    13: {"threshold": 6.0, "field": "integrityImpact", "expected": "LOW"},
    14: {"threshold": 6.0, "field": "availabilityImpact", "expected": "LOW"},
    15: {"threshold": 8.0, "field": "attackComplexity", "expected": "HIGH"},
}

ALLOWED_CVSS_VALUES: dict[str, set[str]] = {
    "attackVector": {"NETWORK", "ADJACENT_NETWORK", "LOCAL", "PHYSICAL"},
    "attackComplexity": {"LOW", "HIGH"},
    "privilegesRequired": {"NONE", "LOW", "HIGH"},
    "userInteraction": {"NONE", "REQUIRED"},
    "scope": {"UNCHANGED", "CHANGED"},
    "confidentialityImpact": {"NONE", "LOW", "HIGH"},
    "integrityImpact": {"NONE", "LOW", "HIGH"},
    "availabilityImpact": {"NONE", "LOW", "HIGH"},
}


def _require_type(value: Any, expected_type: type, message: str) -> Any:
    """Перевіряє тип значення та піднімає ValueError за контрактом модуля."""
    is_valid = isinstance(value, expected_type)
    if expected_type is int and isinstance(value, bool):
        is_valid = False
    if not is_valid:
        raise ValueError(message)
    return value


def _validate_non_empty_str(value: Any, field_name: str) -> str:
    text = _require_type(value, str, f"Поле '{field_name}' має бути непорожнім рядком.")
    if not text.strip():
        raise ValueError(f"Поле '{field_name}' має бути непорожнім рядком.")
    return text


def extract_record(payload: Any, cve_id: str) -> dict[str, Any] | None:
    """Перевіряє структуру відповіді NVD та витягує внутрішній запис вразливості.

    Формат внутрішнього запису (dict):
        - cve_id (str): ідентифікатор вразливості.
        - vuln_status (str | None): статус вразливості в NVD або None.
        - description (str | None): перший непорожній англійський опис або None.
        - metrics_raw (dict[str, Any] | None): словник metrics для подальшої обробки або None.

    Повертає None, якщо список vulnerabilities порожній (запис не знайдено).
    Піднімає ValueError при порушенні контракту даних.
    """
    root = _require_type(
        payload, dict, "Кореневий об'єкт відповіді має бути словником."
    )

    vulnerabilities = _require_type(
        root.get("vulnerabilities"),
        list,
        "Поле 'vulnerabilities' має бути списком із 0 або 1 елемента.",
    )
    if len(vulnerabilities) > 1:
        raise ValueError("Поле 'vulnerabilities' має бути списком із 0 або 1 елемента.")

    if len(vulnerabilities) == 0:
        return None

    item = _require_type(
        vulnerabilities[0],
        dict,
        "Елемент 'vulnerabilities' має містити словник 'cve'.",
    )
    cve_obj = _require_type(
        item.get("cve"),
        dict,
        "Елемент 'vulnerabilities' має містити словник 'cve'.",
    )

    record_id = cve_obj.get("id")
    if record_id != cve_id:
        raise ValueError(
            f"Отриманий id '{record_id}' не збігається із запитаним '{cve_id}'."
        )

    # Перевірка vulnStatus
    vuln_status: str | None = None
    if "vulnStatus" in cve_obj:
        vuln_status = _validate_non_empty_str(cve_obj["vulnStatus"], "vulnStatus")

    # Перевірка descriptions
    description: str | None = None
    if "descriptions" in cve_obj:
        descriptions = _require_type(
            cve_obj["descriptions"],
            list,
            "Поле 'descriptions' має бути списком.",
        )
        for desc in descriptions:
            desc_dict = _require_type(
                desc,
                dict,
                "Елемент 'descriptions' має бути словником.",
            )
            lang = _require_type(
                desc_dict.get("lang"),
                str,
                "Поля 'lang' та 'value' в описі мають бути рядками.",
            )
            val = _require_type(
                desc_dict.get("value"),
                str,
                "Поля 'lang' та 'value' в описі мають бути рядками.",
            )
            if lang == "en" and val.strip() and description is None:
                description = val

    # Попередня перевірка metrics (якщо є)
    metrics_raw: dict[str, Any] | None = None
    if "metrics" in cve_obj:
        metrics_raw = _require_type(
            cve_obj["metrics"],
            dict,
            "Поле 'metrics' має бути словником.",
        )

    return {
        "cve_id": cve_id,
        "vuln_status": vuln_status,
        "description": description,
        "metrics_raw": metrics_raw,
    }


def _select_cvss_v31(metrics: dict[str, Any] | None) -> dict[str, Any] | None:
    """Вибирає потрібну оцінку CVSS v3.1 (пріоритет Primary, інакше перша)."""
    if metrics is None or "cvssMetricV31" not in metrics:
        return None

    metric_list = _require_type(
        metrics["cvssMetricV31"],
        list,
        "Поле 'cvssMetricV31' має бути списком.",
    )

    if len(metric_list) == 0:
        return None

    for entry in metric_list:
        _require_type(entry, dict, "Елемент 'cvssMetricV31' має бути словником.")

    for entry in metric_list:
        if entry.get("type") == "Primary":
            return entry

    return metric_list[0]


def build_report(
    record: dict[str, Any] | None, cve_id: str, variant: int
) -> dict[str, Any]:
    """Формує фінальний словник звіту за правилом обраного варіанта."""
    validated_variant = _require_type(variant, int, "Некоректний номер варіанта.")
    if validated_variant not in VARIANT_RULES:
        raise ValueError("Некоректний номер варіанта.")

    rule = dict(VARIANT_RULES[validated_variant])
    report: dict[str, Any] = {
        "cve_id": cve_id,
        "variant": validated_variant,
        "description": None,
        "vuln_status": None,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "rule": rule,
        "observed": None,
        "decision": "not_found",
    }

    if record is None:
        return report

    vuln_status = record.get("vuln_status")
    report["description"] = record.get("description")
    report["vuln_status"] = vuln_status

    if vuln_status == "Rejected":
        report["decision"] = "rejected"
        return report

    if vuln_status is None:
        report["decision"] = "insufficient_data"
        return report

    selected_metric = _select_cvss_v31(record.get("metrics_raw"))
    if selected_metric is None:
        report["decision"] = "insufficient_data"
        return report

    # Перевірка source
    score_source: str | None = None
    if "source" in selected_metric:
        score_source = _validate_non_empty_str(selected_metric["source"], "source")

    cvss_data = _require_type(
        selected_metric.get("cvssData"),
        dict,
        "Поле 'cvssData' має бути словником.",
    )

    # Перевірка version
    cvss_version: str | None = None
    if "version" in cvss_data:
        cvss_version = _validate_non_empty_str(cvss_data["version"], "version")
        if cvss_version != "3.1":
            raise ValueError("Версія CVSS має дорівнювати '3.1'.")

    # Перевірка vectorString
    vector: str | None = None
    if "vectorString" in cvss_data:
        vector = _validate_non_empty_str(cvss_data["vectorString"], "vectorString")

    # Перевірка baseScore (не bool, скінченне число 0..10)
    if "baseScore" not in cvss_data:
        report["decision"] = "insufficient_data"
        return report

    raw_score = cvss_data["baseScore"]
    if (
        isinstance(raw_score, bool)
        or not isinstance(raw_score, (int, float))
        or not math.isfinite(raw_score)
        or not (0.0 <= float(raw_score) <= 10.0)
    ):
        raise ValueError("Поле 'baseScore' має бути скінченним числом від 0 до 10.")

    score = float(raw_score)

    # Перевірка поля варіанта (для Варіанту 4 це userInteraction)
    target_field = rule["field"]
    if target_field not in cvss_data:
        report["decision"] = "insufficient_data"
        return report

    observed_val = _require_type(
        cvss_data[target_field],
        str,
        f"Некоректне значення для поля '{target_field}'.",
    )
    if observed_val not in ALLOWED_CVSS_VALUES[target_field]:
        raise ValueError(
            f"Некоректне значення '{observed_val}' для поля '{target_field}'."
        )

    report["cvss_version"] = cvss_version
    report["score"] = score
    report["score_source"] = score_source
    report["vector"] = vector
    report["observed"] = observed_val

    if score >= rule["threshold"] and observed_val == rule["expected"]:
        report["decision"] = "review"
    else:
        report["decision"] = "other"

    return report
