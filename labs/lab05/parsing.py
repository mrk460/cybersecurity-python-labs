"""Розбір HTML-сторінок у первинні записи (без аналізу чисел)."""

from pathlib import Path

import pandas as pd
from bs4 import BeautifulSoup

CONTAINER_SELECTOR = "main#measurements"
CARD_SELECTOR = "main#measurements article.measurement"
PAGE_FILES = ("page_1.html", "page_2.html")
RAW_COLUMNS = [
    "source_file",
    "card_index",
    "record_id",
    "observed_at",
    "group",
    "x",
    "y",
]


class PageStructureError(ValueError):
    """Сторінка не містить очікуваного контейнера або карток."""


class InputDataError(Exception):
    """Вхідний файл відсутній, не читається або не є коректним UTF-8."""


def _field_text(card, selector: str) -> str:
    element = card.select_one(selector)
    if element is None:
        return ""
    return element.get_text(" ", strip=True)


def parse_page(html: str, source_file: str) -> list[dict[str, object]]:
    """Повертає первинні записи з карток усередині main#measurements.

    Значення x та y залишаються рядками; відсутнє поле — порожній рядок.
    """
    soup = BeautifulSoup(html, "html.parser")
    if soup.select_one(CONTAINER_SELECTOR) is None:
        raise PageStructureError(
            f"{source_file}: не знайдено контейнер {CONTAINER_SELECTOR}"
        )
    cards = soup.select(CARD_SELECTOR)
    if not cards:
        raise PageStructureError(
            f"{source_file}: у контейнері немає карток article.measurement"
        )

    records: list[dict[str, object]] = []
    for index, card in enumerate(cards, start=1):
        time_element = card.select_one("time")
        observed_at = "" if time_element is None else time_element.get("datetime", "")
        records.append(
            {
                "source_file": source_file,
                "card_index": index,
                "record_id": (card.get("data-id") or "").strip(),
                "observed_at": str(observed_at).strip(),
                "group": _field_text(card, ".group"),
                "x": _field_text(card, ".x"),
                "y": _field_text(card, ".y"),
            }
        )
    return records


def read_page(path: Path) -> str:
    """Читає UTF-8 файл; помилки перетворює на InputDataError."""
    try:
        return path.read_text(encoding="utf-8")
    except FileNotFoundError as error:
        raise InputDataError(f"файл не знайдено: {path}") from error
    except UnicodeDecodeError as error:
        raise InputDataError(f"файл не є коректним UTF-8: {path}") from error
    except OSError as error:
        raise InputDataError(f"не вдалося прочитати {path}: {error}") from error


def load_raw_table(input_dir: Path) -> pd.DataFrame:
    """Розбирає page_1.html і page_2.html (у цьому порядку) в один DataFrame."""
    records: list[dict[str, object]] = []
    for name in PAGE_FILES:
        html = read_page(input_dir / name)
        records.extend(parse_page(html, name))
    return pd.DataFrame(records, columns=RAW_COLUMNS)
