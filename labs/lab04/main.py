"""Консольна утиліта: пошук CVE в NVD (або в локальному файлі) і JSON-звіт."""

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

import requests

from labs.lab04 import analysis, api_client
from shared.student import VARIANT_NUMBER

CVE_PATTERN = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")


def _cve_id(value: str) -> str:
    if not CVE_PATTERN.fullmatch(value):
        raise argparse.ArgumentTypeError(
            "expected an identifier like CVE-2021-44228 (uppercase)"
        )
    return value


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Перегляд запису про вразливість у NVD за правилом варіанта."
    )
    parser.add_argument("--cve", required=True, type=_cve_id, help="ідентифікатор CVE")
    parser.add_argument(
        "--input", help="шлях до локальної відповіді NVD (UTF-8 JSON), без мережі"
    )
    return parser


def _valid_variant(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= 15


def load_response(path: str | Path) -> Any:
    """Читає UTF-8 JSON-файл. Помилки: OSError, ValueError (у т.ч. JSONDecodeError)."""
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _error(message: str) -> None:
    print(f"Error: {message}", file=sys.stderr)


def main(argv: list[str] | None = None) -> int:
    """Запускає утиліту й повертає код завершення (0, 1 або 2)."""
    if not _valid_variant(VARIANT_NUMBER):
        _error("VARIANT_NUMBER in shared/student.py must be an integer from 1 to 15.")
        return 2
    args = _build_parser().parse_args(argv)

    try:
        if args.input is not None:
            try:
                payload = load_response(args.input)
            except OSError:
                _error(f"cannot read input file: {args.input}")
                return 1
            except ValueError:
                _error("input file is not valid UTF-8 JSON.")
                return 1
        else:
            payload = api_client.fetch_response(args.cve)
    except requests.exceptions.Timeout:
        _error("the request to NVD timed out.")
        return 1
    except requests.exceptions.ConnectionError:
        _error("cannot connect to NVD.")
        return 1
    except requests.exceptions.HTTPError as exc:
        status = exc.response.status_code if exc.response is not None else "unknown"
        _error(f"NVD returned an HTTP error (status {status}).")
        return 1
    except api_client.UnexpectedStatusError as exc:
        _error(f"NVD returned an unexpected status {exc.status_code}.")
        return 1
    except requests.exceptions.JSONDecodeError:
        _error("NVD response is not valid JSON.")
        return 1
    except requests.exceptions.RequestException:
        _error("the request to NVD failed.")
        return 1

    try:
        record = analysis.extract_record(payload, args.cve)
        report = analysis.build_report(record, args.cve, VARIANT_NUMBER)
    except ValueError as exc:
        _error(f"invalid data: {exc}")
        return 1

    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
