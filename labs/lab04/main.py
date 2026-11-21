"""Точка входу CLI-утиліти для аналізу записів NVD CVE."""

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

from labs.lab04.analysis import build_report, extract_record
from labs.lab04.api_client import ApiClientError, fetch_response
from shared.student import VARIANT_NUMBER

CVE_PATTERN = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,}$")


def load_response(path: Path) -> Any:
    """Зчитує та декодує локальний UTF-8 JSON-файл із відповіддю NVD."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"Не вдалося прочитати файл '{path}'.") from exc

    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Файл '{path}' містить некоректний JSON.") from exc


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Аналіз запису про вразливість NVD за правилом варіанта."
    )
    parser.add_argument(
        "--cve",
        required=True,
        help="Ідентифікатор вразливості у форматі CVE-YYYY-NNNN.",
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=None,
        help="Шлях до локального JSON-файлу відповіді NVD.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """Виконує отримання, аналіз даних і виведення JSON-звіту."""
    if (
        isinstance(VARIANT_NUMBER, bool)
        or not isinstance(VARIANT_NUMBER, int)
        or not (1 <= VARIANT_NUMBER <= 15)
    ):
        print("Помилка: некоректний номер варіанта у shared.student.", file=sys.stderr)
        return 2

    args = _parse_args(argv)

    if not CVE_PATTERN.fullmatch(args.cve):
        print(
            "Помилка: ідентифікатор --cve має відповідати шаблону CVE-YYYY-NNNN.",
            file=sys.stderr,
        )
        return 2

    try:
        if args.input is not None:
            payload = load_response(args.input)
        else:
            payload = fetch_response(args.cve)

        record = extract_record(payload, args.cve)
        report = build_report(record, args.cve, VARIANT_NUMBER)
    except (ApiClientError, ValueError) as exc:
        print(f"Помилка: {exc}", file=sys.stderr)
        return 1

    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
