"""Аргументи командного рядка та послідовність виконання лабораторної №5."""

import argparse
import json
import sys
from pathlib import Path

from labs.lab05 import analysis, parsing
from shared.student import VARIANT_NUMBER

OUTPUT_FILES = ("clean.csv", "rejected.csv", "group_summary.csv", "summary.json")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="HTML-сторінки варіанта → очищені дані та аналітичний звіт."
    )
    parser.add_argument(
        "--input-dir", required=True, type=Path, help="каталог page_1/page_2.html"
    )
    parser.add_argument(
        "--output-dir", required=True, type=Path, help="новий або порожній каталог"
    )
    return parser


def _error(message: str) -> None:
    print(f"Помилка: {message}", file=sys.stderr)


def _check_output_dir(path: Path) -> str | None:
    if path.exists() and not path.is_dir():
        return f"шлях результатів не є каталогом: {path}"
    if path.is_dir() and any(path.iterdir()):
        return f"каталог результатів непорожній, перезапис скасовано: {path}"
    return None


def write_outputs(
    output_dir: Path,
    cleaned: analysis.CleaningResult,
    summary_table,
    summary: dict,
) -> None:
    """Записує чотири вихідні файли (UTF-8, CSV без індексу)."""
    output_dir.mkdir(parents=True, exist_ok=True)
    cleaned.clean.to_csv(
        output_dir / "clean.csv", index=False, encoding="utf-8", date_format="%Y-%m-%d"
    )
    rejected_columns = [*parsing.RAW_COLUMNS, "reason"]
    cleaned.rejected.reindex(columns=rejected_columns).to_csv(
        output_dir / "rejected.csv", index=False, encoding="utf-8"
    )
    summary_table.to_csv(
        output_dir / "group_summary.csv", index=False, encoding="utf-8"
    )
    text = json.dumps(summary, ensure_ascii=False, indent=2, allow_nan=False)
    (output_dir / "summary.json").write_text(text + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        settings = analysis.get_variant_settings(VARIANT_NUMBER)
    except ValueError as error:
        _error(str(error))
        return 2
    threshold = settings["threshold"]

    problem = _check_output_dir(args.output_dir)
    if problem:
        _error(problem)
        return 1

    # 1. Читання, перевірка та аналіз — до будь-якого запису.
    try:
        raw = parsing.load_raw_table(args.input_dir)
        cleaned = analysis.clean_table(raw)
        if cleaned.clean.empty:
            _error(f"після очищення немає придатних рядків ({args.input_dir})")
            return 1
        results = analysis.analyze(cleaned.clean, threshold)
    except parsing.InputDataError as error:
        _error(str(error))
        return 1
    except parsing.PageStructureError as error:
        _error(f"неправильна структура сторінки — {error}")
        return 1
    except analysis.AnalysisError as error:
        _error(f"помилка обчислення — {error}")
        return 1

    summary = analysis.build_summary(
        VARIANT_NUMBER,
        threshold,
        cleaned.quality,
        results["numpy_summary"],
        results["correlation"],
    )

    # 2. Запис результатів.
    try:
        write_outputs(args.output_dir, cleaned, results["group_summary"], summary)
    except (OSError, ValueError) as error:
        _error(f"не вдалося записати {args.output_dir}: {error}. Результат неповний.")
        return 1

    print(f"Варіант {VARIANT_NUMBER}: {settings['domain']}; поріг T = {threshold}")
    print("Якість:", json.dumps(cleaned.quality, ensure_ascii=False))
    print(
        analysis.conclusion(results["group_summary"], results["correlation"], threshold)
    )
    print(f"Успіх: записано {', '.join(OUTPUT_FILES)} у {args.output_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
