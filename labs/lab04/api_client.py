"""HTTP-клієнт для отримання даних про вразливості з NVD CVE API 2.0."""

import os
from typing import Any

import requests

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
REQUEST_TIMEOUT = (3.05, 10)


class ApiClientError(Exception):
    """Помилка під час виконання запиту або отримання відповіді від NVD API."""


def build_headers() -> dict[str, str]:
    """Формує HTTP-заголовки для запиту, додаючи apiKey за наявності."""
    headers = {"Accept": "application/json"}
    api_key = os.getenv("NVD_API_KEY")
    if api_key is not None:
        cleaned_key = api_key.strip()
        if cleaned_key:
            headers["apiKey"] = cleaned_key
    return headers


def fetch_response(cve_id: str) -> Any:
    """Виконує GET-запит до NVD API за вказаним CVE ID та повертає декодований JSON."""
    headers = build_headers()
    try:
        response = requests.get(
            NVD_API_URL,
            params={"cveId": cve_id},
            headers=headers,
            timeout=REQUEST_TIMEOUT,
            allow_redirects=False,
        )
    except requests.exceptions.Timeout as exc:
        raise ApiClientError(
            "Перевищено час очікування відповіді від NVD API."
        ) from exc
    except requests.exceptions.RequestException as exc:
        raise ApiClientError("Помилка мережевого з'єднання з NVD API.") from exc

    try:
        response.raise_for_status()
    except requests.exceptions.HTTPError as exc:
        raise ApiClientError(
            f"NVD API повернув HTTP-помилку: статус {response.status_code}."
        ) from exc

    if response.status_code != 200:
        raise ApiClientError(
            f"Неочікуваний HTTP-статус відповіді: {response.status_code}."
        )

    try:
        return response.json()
    except (ValueError, requests.exceptions.JSONDecodeError) as exc:
        raise ApiClientError("Не вдалося декодувати тіло відповіді як JSON.") from exc
