import argparse
import json
import sys
from pathlib import Path

import pandas as pd

from labs.lab05.analysis import AnalysisError, analyze_dataset, clean_records
from labs.lab05.parsing import PageStructureError, parse_page
from shared.student import VARIANT_NUMBER

VARIANT_CONFIG: dict[int, dict[str, object]] = {
    4: {
        "domain": "Освітні курси: курс",
        "x_label": "Тривалість, год",
        "y_label": "Вартість, грн",
        "threshold": 5000,
    }
}


def run_pipeline(input_dir: Path, output_dir: Path) -> None:
    if VARIANT_NUMBER not in VARIANT_CONFIG:
        raise ValueError(
            f"Варіант {VARIANT_NUMBER} не налаштовано. Очікується варіант 4."
        )

    if not input_dir.exists() or not input_dir.is_dir():
        raise FileNotFoundError(f"Вхідний каталог не знайдено: {input_dir}")

    page_files = ["page_1.html", "page_2.html"]
    all_records: list[dict[str, str | int]] = []

    for fname in page_files:
        fpath = input_dir / fname
        if not fpath.is_file():
            raise FileNotFoundError(f"Відсутній обов'язковий вхідний файл: {fpath}")
        try:
            html_text = fpath.read_text(encoding="utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError(f"Файл '{fpath}' має некоректне кодування UTF-8.") from exc

        records = parse_page(html_text, fname)
        all_records.extend(records)

    raw_df = pd.DataFrame(all_records)
    clean_df, rejected_df, quality = clean_records(raw_df)

    threshold = VARIANT_CONFIG[VARIANT_NUMBER]["threshold"]
    group_summary_df, summary_data = analyze_dataset(
        clean_df=clean_df,
        quality=quality,
        variant=VARIANT_NUMBER,
        threshold=threshold,  # type: ignore[arg-type]
    )

    if output_dir.exists():
        if not output_dir.is_dir():
            raise FileExistsError(
                f"Шлях результатів існує і не є каталогом: {output_dir}"
            )
        if any(output_dir.iterdir()):
            raise FileExistsError(
                f"Цільовий каталог '{output_dir}' непорожній. "
                "Вкажіть новий або порожній каталог для захисту попередніх результатів."
            )
    else:
        output_dir.mkdir(parents=True, exist_ok=True)

    try:
        clean_df.to_csv(output_dir / "clean.csv", index=False, encoding="utf-8")
        rejected_df.to_csv(output_dir / "rejected.csv", index=False, encoding="utf-8")
        group_summary_df.to_csv(
            output_dir / "group_summary.csv", index=False, encoding="utf-8"
        )
        with (output_dir / "summary.json").open("w", encoding="utf-8") as jf:
            json.dump(summary_data, jf, ensure_ascii=False, indent=2, allow_nan=False)
    except OSError as exc:
        raise OSError(
            f"Помилка запису вихідних файлів у '{output_dir}'. Результат може бути неповним."
        ) from exc


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Лабораторна робота №5: парсинг HTML та аналіз даних (Варіант 4)."
    )
    parser.add_argument(
        "--input-dir",
        type=Path,
        required=True,
        help="Шлях до каталогу з page_1.html та page_2.html",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        required=True,
        help="Шлях до нового або порожнього каталогу для збереження результатів",
    )
    args = parser.parse_args()

    try:
        run_pipeline(args.input_dir, args.output_dir)
    except (
        FileNotFoundError,
        FileExistsError,
        PageStructureError,
        AnalysisError,
        ValueError,
        OSError,
    ) as err:
        print(f"Помилка виконання: {err}", file=sys.stderr)
        sys.exit(1)

    print(f"Успішно виконано! Чотири файли збережено у: {args.output_dir}")


if __name__ == "__main__":
    main()
