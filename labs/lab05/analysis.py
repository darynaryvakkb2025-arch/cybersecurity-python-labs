import math
import re
from datetime import date
from typing import Any

import numpy as np
import pandas as pd
from scipy import stats

ALLOWED_GROUPS = {"group-1", "group-2", "group-3", "group-4"}
DATE_PATTERN = re.compile(r"^\d{4}-\d{2}-\d{2}$")
MISSING_Y_TOKENS = {"", "—", "-", "n/a", "na", "null", "none"}


class AnalysisError(ValueError):
    """Помилка під час аналізу або обчислень."""


def _is_valid_date(val: str) -> bool:
    if not DATE_PATTERN.match(val):
        return False
    try:
        date.fromisoformat(val)
        return True
    except ValueError:
        return False


def _parse_non_negative_float(raw_val: str) -> float | None:
    cleaned = raw_val.strip().replace(",", ".")
    if not cleaned:
        return None
    try:
        num = float(cleaned)
    except ValueError:
        return None
    if not math.isfinite(num) or num < 0:
        return None
    return num


def clean_records(
    raw_df: pd.DataFrame,
) -> tuple[pd.DataFrame, pd.DataFrame, dict[str, int]]:
    """Очищує первинну таблицю, повертає (clean_df, rejected_df, quality_metrics)."""
    raw_count = len(raw_df)
    valid_rows: list[dict[str, Any]] = []
    rejected_rows: list[dict[str, Any]] = []

    for row in raw_df.to_dict(orient="records"):
        record_id = str(row.get("record_id", "")).strip()
        observed_at = str(row.get("observed_at", "")).strip()
        group = str(row.get("group", "")).strip()
        x_raw = str(row.get("x", "")).strip()
        y_raw = str(row.get("y", "")).strip()

        reason: str | None = None

        if not record_id:
            reason = "Порожній обов'язковий ідентифікатор record_id"
        elif not _is_valid_date(observed_at):
            reason = f"Некоректна дата observed_at: '{observed_at}'"
        elif group not in ALLOWED_GROUPS:
            reason = f"Неприпустиме значення групи: '{group}'"
        else:
            x_num = _parse_non_negative_float(x_raw)
            if x_num is None:
                reason = f"Некоректне або від'ємне значення x: '{x_raw}'"
            else:
                if y_raw.lower() in MISSING_Y_TOKENS:
                    y_num = np.nan
                else:
                    parsed_y = _parse_non_negative_float(y_raw)
                    if parsed_y is None:
                        reason = f"Некоректне або від'ємне значення y: '{y_raw}'"
                    else:
                        y_num = parsed_y

        if reason is not None:
            rej_row = dict(row)
            rej_row["reason"] = reason
            rejected_rows.append(rej_row)
        else:
            valid_rows.append(
                {
                    "source_file": row["source_file"],
                    "card_index": int(row["card_index"]),
                    "record_id": record_id,
                    "observed_at": observed_at,
                    "group": group,
                    "x": float(x_num),
                    "y": float(y_num) if not pd.isna(y_num) else np.nan,
                }
            )

    rejected_columns = list(raw_df.columns) + ["reason"]
    rejected_df = pd.DataFrame(rejected_rows, columns=rejected_columns)

    clean_columns = [
        "source_file",
        "card_index",
        "record_id",
        "observed_at",
        "group",
        "x",
        "y",
    ]
    if not valid_rows:
        raise AnalysisError("Після очищення не залишилося жодного придатного рядка.")

    valid_df = pd.DataFrame(valid_rows, columns=clean_columns)
    before_dedup = len(valid_df)
    clean_df = valid_df.drop_duplicates(subset=["record_id"], keep="first").reset_index(
        drop=True
    )
    duplicate_count = before_dedup - len(clean_df)

    clean_count = len(clean_df)
    rejected_count = len(rejected_df)
    missing_y_count = int(clean_df["y"].isna().sum())

    if raw_count != rejected_count + duplicate_count + clean_count:
        raise AnalysisError("Порушено баланс контролю якості записів.")

    quality = {
        "raw_count": int(raw_count),
        "rejected_count": int(rejected_count),
        "duplicate_count": int(duplicate_count),
        "clean_count": int(clean_count),
        "missing_y_count": int(missing_y_count),
    }
    return clean_df, rejected_df, quality


def _compute_correlation(df: pd.DataFrame) -> dict[str, Any]:
    paired = df[df["x"].notna() & df["y"].notna()]
    pairs_count = len(paired)

    if pairs_count < 3:
        return {"pairs": pairs_count, "r": None, "status": "insufficient_data"}

    x_arr = paired["x"].to_numpy(dtype=float)
    y_arr = paired["y"].to_numpy(dtype=float)

    if np.ptp(x_arr) == 0.0 or np.ptp(y_arr) == 0.0:
        return {"pairs": pairs_count, "r": None, "status": "constant_input"}

    res = stats.pearsonr(x_arr, y_arr)
    r_val = float(res.statistic)
    if not math.isfinite(r_val):
        raise AnalysisError(
            "Отримано нескінченне або невизначене значення кореляції Пірсона."
        )

    return {"pairs": pairs_count, "r": r_val, "status": "ok"}


def analyze_dataset(
    clean_df: pd.DataFrame,
    quality: dict[str, int],
    variant: int,
    threshold: float,
) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Будує групове зведення, обчислює статистики NumPy та кореляцію Пірсона."""
    summary_rows: list[dict[str, Any]] = []
    for group_name, grp in clean_df.groupby("group", sort=True):
        rows_cnt = len(grp)
        known_series = grp["y"].dropna()
        known_cnt = len(known_series)
        missing_cnt = rows_cnt - known_cnt

        if known_cnt > 0:
            mean_val: float | str = float(known_series.mean())
            median_val: float | str = float(known_series.median())
            above_cnt = int((known_series >= threshold).sum())
        else:
            mean_val = ""
            median_val = ""
            above_cnt = 0

        summary_rows.append(
            {
                "group": str(group_name),
                "rows": rows_cnt,
                "known_y": known_cnt,
                "missing_y": missing_cnt,
                "mean_y": mean_val,
                "median_y": median_val,
                "above_count": above_cnt,
            }
        )

    group_summary_df = (
        pd.DataFrame(
            summary_rows,
            columns=[
                "group",
                "rows",
                "known_y",
                "missing_y",
                "mean_y",
                "median_y",
                "above_count",
            ],
        )
        .sort_values("group", ascending=True)
        .reset_index(drop=True)
    )

    all_known_y = clean_df["y"].dropna().to_numpy(dtype=float)
    if len(all_known_y) == 0:
        numpy_summary = {"mean_y": None, "std_y": None}
    else:
        if not np.all(np.isfinite(all_known_y)):
            raise AnalysisError("Масив відомих значень y містить нескінченні числа.")
        mean_y = float(np.mean(all_known_y))
        std_y = float(np.std(all_known_y, ddof=0))
        if not (math.isfinite(mean_y) and math.isfinite(std_y)):
            raise AnalysisError(
                "Помилка обчислення середнього або стандартного відхилення NumPy."
            )
        numpy_summary = {"mean_y": mean_y, "std_y": std_y}

    overall_corr = _compute_correlation(clean_df)
    by_group_corr: dict[str, Any] = {}
    for group_name in sorted(clean_df["group"].unique()):
        grp_df = clean_df[clean_df["group"] == group_name]
        by_group_corr[str(group_name)] = _compute_correlation(grp_df)

    summary_data: dict[str, Any] = {
        "variant": int(variant),
        "threshold": threshold,
        "quality": quality,
        "numpy_summary": numpy_summary,
        "correlation": {
            "overall": overall_corr,
            "by_group": by_group_corr,
        },
    }

    return group_summary_df, summary_data
