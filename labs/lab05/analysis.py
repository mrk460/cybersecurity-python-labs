"""Очищення первинної таблиці, групові зведення, NumPy-статистики та кореляція."""

from dataclasses import dataclass
from typing import Any

import numpy as np
import pandas as pd
from scipy import stats

VALID_GROUPS = ("group-1", "group-2", "group-3", "group-4")
MISSING_Y_MARKERS = {"", "—", "–"}
DATE_PATTERN = r"\d{4}-\d{2}-\d{2}"
MIN_PAIRS = 3

CLEAN_COLUMNS = [
    "record_id",
    "source_file",
    "card_index",
    "observed_at",
    "group",
    "x",
    "y",
]
SUMMARY_COLUMNS = [
    "group",
    "rows",
    "known_y",
    "missing_y",
    "mean_y",
    "median_y",
    "above_count",
]

VARIANT_SETTINGS: dict[int, dict[str, Any]] = {
    2: {
        "domain": "Оренда житла: оголошення",
        "x_label": "Площа, м²",
        "y_label": "Місячна орендна плата, грн",
        "threshold": 20000,
    },
}


class AnalysisError(Exception):
    """Обчислення дало NaN, нескінченність або інший некоректний результат."""


@dataclass
class CleaningResult:
    clean: pd.DataFrame
    rejected: pd.DataFrame
    quality: dict[str, int]


def get_variant_settings(variant: int) -> dict[str, Any]:
    try:
        return VARIANT_SETTINGS[variant]
    except KeyError as error:
        raise ValueError(f"налаштування для варіанта {variant} не задано") from error


def _to_number(text: pd.Series) -> pd.Series:
    """Прибирає пробіли, замінює десяткову кому та перетворює на float."""
    normalized = text.astype(str).str.strip().str.replace(",", ".", regex=False)
    return pd.to_numeric(normalized, errors="coerce").astype(float)


def _first_reason(reason: pd.Series, mask: pd.Series, text: str) -> pd.Series:
    """Записує причину лише для рядків, які ще не мають причини."""
    return reason.mask(mask & reason.eq(""), text)


def clean_table(raw: pd.DataFrame) -> CleaningResult:
    """Застосовує правила розділу 3.3 у заданому порядку."""
    raw = raw.reset_index(drop=True)
    text = raw.fillna("").astype({c: str for c in ("record_id", "observed_at")})
    record_id = text["record_id"].str.strip()
    observed_text = text["observed_at"].str.strip()
    group = text["group"].astype(str).str.strip()
    x_text = text["x"].astype(str).str.strip()
    y_text = text["y"].astype(str).str.strip()

    observed = pd.to_datetime(observed_text, format="%Y-%m-%d", errors="coerce")
    date_ok = observed_text.str.fullmatch(DATE_PATTERN) & observed.notna()

    x = _to_number(x_text)
    y_missing = y_text.isin(MISSING_Y_MARKERS)
    y = _to_number(y_text).where(~y_missing)

    reason = pd.Series("", index=raw.index, dtype=object)
    reason = _first_reason(reason, record_id.eq(""), "record_id порожній")
    reason = _first_reason(
        reason, ~date_ok, "observed_at не є реальною датою YYYY-MM-DD"
    )
    reason = _first_reason(reason, ~group.isin(VALID_GROUPS), "невідома група")
    reason = _first_reason(reason, x_text.eq(""), "x відсутній")
    reason = _first_reason(reason, x.isna(), "x не є числом")
    reason = _first_reason(reason, ~np.isfinite(x.fillna(0)), "x нескінченний")
    reason = _first_reason(reason, x.lt(0), "x від'ємний")
    y_known = ~y_missing
    reason = _first_reason(reason, y_known & y.isna(), "y не є числом")
    reason = _first_reason(
        reason, y_known & ~np.isfinite(y.fillna(0)), "y нескінченний"
    )
    reason = _first_reason(reason, y_known & y.lt(0), "y від'ємний")

    invalid = reason.ne("")
    rejected = raw.loc[invalid].copy()
    rejected["reason"] = reason[invalid]

    valid = pd.DataFrame(
        {
            "record_id": record_id,
            "source_file": raw["source_file"],
            "card_index": raw["card_index"],
            "observed_at": observed,
            "group": group,
            "x": x,
            "y": y,
        }
    ).loc[~invalid]
    valid = valid.sort_values(["source_file", "card_index"], kind="stable").reset_index(
        drop=True
    )
    clean = valid.drop_duplicates(subset="record_id", keep="first").reset_index(
        drop=True
    )

    quality = {
        "raw_count": len(raw),
        "rejected_count": int(invalid.sum()),
        "duplicate_count": len(valid) - len(clean),
        "clean_count": len(clean),
        "missing_y_count": int(clean["y"].isna().sum()),
    }
    if quality["raw_count"] != (
        quality["rejected_count"] + quality["duplicate_count"] + quality["clean_count"]
    ):
        raise AnalysisError("порушено баланс raw = rejected + duplicate + clean")
    return CleaningResult(clean[CLEAN_COLUMNS], rejected, quality)


def group_summary(clean: pd.DataFrame, threshold: float) -> pd.DataFrame:
    """Зведення за групами: кількості, середнє, медіана, кількість y >= T."""
    if clean.empty:
        return pd.DataFrame(columns=SUMMARY_COLUMNS)
    grouped = clean.groupby("group", sort=True)
    summary = grouped.agg(
        rows=("y", "size"),
        known_y=("y", "count"),
        mean_y=("y", "mean"),
        median_y=("y", "median"),
    )
    summary["missing_y"] = summary["rows"] - summary["known_y"]
    summary["above_count"] = (
        clean["y"].ge(threshold).groupby(clean["group"]).sum().astype(int)
    )
    return summary.reset_index().sort_values("group")[SUMMARY_COLUMNS]


def numpy_summary(clean: pd.DataFrame) -> dict[str, float | None]:
    """Середнє та стандартне відхилення (ddof=0) усіх відомих y."""
    values = clean["y"].dropna().to_numpy(dtype=float)
    if values.size == 0:
        return {"mean_y": None, "std_y": None}
    if not np.all(np.isfinite(values)):
        raise AnalysisError("масив y містить нескінченні значення")
    mean = float(np.mean(values))
    std = float(np.std(values, ddof=0))
    if not (np.isfinite(mean) and np.isfinite(std)):
        raise AnalysisError("середнє або стандартне відхилення не є скінченним")
    return {"mean_y": mean, "std_y": std}


def pearson(x: pd.Series, y: pd.Series) -> dict[str, Any]:
    """Кореляція Пірсона для повних пар однієї таблиці."""
    complete = x.notna() & y.notna()
    xs = x[complete].to_numpy(dtype=float)
    ys = y[complete].to_numpy(dtype=float)
    pairs = int(xs.size)
    if pairs < MIN_PAIRS:
        return {"pairs": pairs, "r": None, "status": "insufficient_data"}
    if np.all(xs == xs[0]) or np.all(ys == ys[0]):
        return {"pairs": pairs, "r": None, "status": "constant_input"}
    r = float(stats.pearsonr(xs, ys).statistic)
    if not np.isfinite(r):
        raise AnalysisError("pearsonr повернув невизначений коефіцієнт")
    return {"pairs": pairs, "r": r, "status": "ok"}


def correlation_report(clean: pd.DataFrame) -> dict[str, Any]:
    by_group = {
        str(name): pearson(part["x"], part["y"])
        for name, part in clean.groupby("group", sort=True)
    }
    return {"overall": pearson(clean["x"], clean["y"]), "by_group": by_group}


def build_summary(
    variant: int,
    threshold: float,
    quality: dict[str, int],
    numbers: dict[str, float | None],
    correlation: dict[str, Any],
) -> dict[str, Any]:
    return {
        "variant": int(variant),
        "threshold": threshold,
        "quality": {key: int(value) for key, value in quality.items()},
        "numpy_summary": numbers,
        "correlation": correlation,
    }


def analyze(clean: pd.DataFrame, threshold: float) -> dict[str, Any]:
    """Повертає зведення, NumPy-статистики та кореляцію для чистої таблиці."""
    return {
        "group_summary": group_summary(clean, threshold),
        "numpy_summary": numpy_summary(clean),
        "correlation": correlation_report(clean),
    }


def conclusion(
    summary_table: pd.DataFrame,
    correlation: dict[str, Any],
    threshold: float,
) -> str:
    """Короткий текстовий висновок для варіанта 2 (оренда житла)."""
    lines: list[str] = []
    if not summary_table.empty and summary_table["above_count"].max() > 0:
        best = summary_table["above_count"].max()
        leaders = summary_table.loc[summary_table["above_count"] == best, "group"]
        lines.append(
            f"Найбільше оголошень з орендною платою >= {threshold:g} грн "
            f"({best}) у групі(ах): {', '.join(leaders)}."
        )
    else:
        lines.append(f"Жодне оголошення не досягло порога {threshold:g} грн.")

    overall = correlation["overall"]
    if overall["status"] == "ok":
        lines.append(
            f"Загальний r = {overall['r']:.3f} за {overall['pairs']} парами: "
            "чим більша площа, тим вища плата (лінійна тенденція)."
        )
    else:
        lines.append(f"Загальна кореляція: {overall['status']}.")
    for name, result in correlation["by_group"].items():
        if result["status"] == "ok":
            value = f"r = {result['r']:.3f}"
        elif result["status"] == "constant_input":
            value = "constant_input — площа x однакова в усіх парах, r не визначений"
        else:
            value = result["status"]
        lines.append(f"  {name}: {value} (пар: {result['pairs']})")
    return "\n".join(lines)
