import json
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from labs.lab05 import analysis, main, parsing

DATA_DIR = Path(__file__).resolve().parents[1] / "data" / "variant_02"


def card(record_id="T-1", date="2026-10-19", group="group-1", x="1", y="10"):
    return (
        f'<article class="measurement" data-id="{record_id}">'
        f"<h2>Obs <span>1</span></h2>"
        f'<time datetime="{date}">Date</time>'
        f'<span class="group"> {group} </span>'
        f'<span class="x"> {x} </span>'
        f'<span class="y"> {y} </span>'
        "</article>"
    )


def page(*cards, outside=""):
    return f"<html><body>{outside}<main id='measurements'>{''.join(cards)}</main>"


def raw_table(rows):
    records = []
    for index, row in enumerate(rows, start=1):
        base = {
            "source_file": "page_1.html",
            "card_index": index,
            "record_id": f"T-{index}",
            "observed_at": "2026-10-19",
            "group": "group-1",
            "x": str(index),
            "y": "10",
        }
        base.update(row)
        records.append(base)
    return pd.DataFrame(records, columns=parsing.RAW_COLUMNS)


# --- Розбір HTML ---------------------------------------------------------


def test_card_inside_container_is_parsed_and_outside_is_skipped():
    outside = '<aside><span class="y">999999</span></aside>' + card("OUT")
    html = page(card("IN-1", x=" 12,5 ", y="—"), outside=outside)
    records = parsing.parse_page(html, "page_1.html")
    assert records == [
        {
            "source_file": "page_1.html",
            "card_index": 1,
            "record_id": "IN-1",
            "observed_at": "2026-10-19",
            "group": "group-1",
            "x": "12,5",
            "y": "—",
        }
    ]


def test_missing_field_becomes_empty_string():
    html = page('<article class="measurement" data-id="A"><span class="x">1</span>')
    record = parsing.parse_page(html, "page_1.html")[0]
    assert record["y"] == "" and record["group"] == "" and record["observed_at"] == ""


@pytest.mark.parametrize(
    "html",
    ["<html><body></body></html>", page()],
    ids=["no_container", "no_cards"],
)
def test_missing_container_or_cards_raises(html):
    with pytest.raises(parsing.PageStructureError):
        parsing.parse_page(html, "page_1.html")


# --- Очищення ------------------------------------------------------------


def test_decimal_comma_missing_y_and_bad_y():
    raw = raw_table(
        [{"x": "12,5", "y": "1000,50"}, {"y": "—"}, {"y": ""}, {"y": "abc"}]
    )
    result = analysis.clean_table(raw)
    assert result.clean["x"].iloc[0] == pytest.approx(12.5)
    assert result.clean["y"].iloc[0] == pytest.approx(1000.5)
    assert list(result.clean["record_id"]) == ["T-1", "T-2", "T-3"]
    assert result.clean["y"].isna().sum() == 2
    assert list(result.rejected["record_id"]) == ["T-4"]
    assert result.rejected["reason"].iloc[0] == "y не є числом"
    assert result.quality["missing_y_count"] == 2


@pytest.mark.parametrize(
    ("row", "reason"),
    [
        ({"record_id": "  "}, "record_id порожній"),
        ({"observed_at": "2026-02-30"}, "observed_at не є реальною датою YYYY-MM-DD"),
        ({"observed_at": "2026-1-05"}, "observed_at не є реальною датою YYYY-MM-DD"),
        ({"group": "group-5"}, "невідома група"),
        ({"x": ""}, "x відсутній"),
        ({"x": "-1"}, "x від'ємний"),
        ({"x": "nan"}, "x не є числом"),
        ({"y": "inf"}, "y нескінченний"),
        ({"y": "-5"}, "y від'ємний"),
    ],
    ids=[
        "empty_id",
        "impossible_date",
        "bad_date_format",
        "unknown_group",
        "missing_x",
        "negative_x",
        "nan_x",
        "infinite_y",
        "negative_y",
    ],
)
def test_invalid_rows_are_rejected_with_reason(row, reason):
    result = analysis.clean_table(raw_table([row]))
    assert result.clean.empty
    assert result.rejected["reason"].tolist() == [reason]


def test_zero_is_a_known_value():
    result = analysis.clean_table(raw_table([{"x": "0", "y": "0"}]))
    assert result.clean["y"].iloc[0] == 0
    assert result.quality["missing_y_count"] == 0


def test_duplicate_id_keeps_first_valid_occurrence():
    raw = raw_table(
        [
            {"record_id": "D", "y": "bad"},
            {"record_id": "D", "y": "1"},
            {"record_id": "D", "y": "2", "source_file": "page_2.html", "card_index": 1},
        ]
    )
    result = analysis.clean_table(raw)
    assert result.clean["y"].tolist() == [1.0]
    assert result.clean["source_file"].iloc[0] == "page_1.html"
    assert result.quality == {
        "raw_count": 3,
        "rejected_count": 1,
        "duplicate_count": 1,
        "clean_count": 1,
        "missing_y_count": 0,
    }


# --- Контрольний приклад 6.2 ---------------------------------------------


def test_control_example_from_section_6_2():
    raw = raw_table([{"x": "1", "y": "10"}, {"x": "2", "y": ""}, {"x": "3", "y": "30"}])
    cleaned = analysis.clean_table(raw)
    results = analysis.analyze(cleaned.clean, threshold=30)
    row = results["group_summary"].iloc[0].to_dict()
    assert row == {
        "group": "group-1",
        "rows": 3,
        "known_y": 2,
        "missing_y": 1,
        "mean_y": pytest.approx(20.0),
        "median_y": pytest.approx(20.0),
        "above_count": 1,
    }
    summary = analysis.build_summary(
        1, 30, cleaned.quality, results["numpy_summary"], results["correlation"]
    )
    assert summary == {
        "variant": 1,
        "threshold": 30,
        "quality": {
            "raw_count": 3,
            "rejected_count": 0,
            "duplicate_count": 0,
            "clean_count": 3,
            "missing_y_count": 1,
        },
        "numpy_summary": {"mean_y": 20.0, "std_y": 10.0},
        "correlation": {
            "overall": {"pairs": 2, "r": None, "status": "insufficient_data"},
            "by_group": {
                "group-1": {"pairs": 2, "r": None, "status": "insufficient_data"}
            },
        },
    }
    json.dumps(summary, allow_nan=False)


def test_group_without_known_y_has_empty_mean_and_zero_above():
    cleaned = analysis.clean_table(raw_table([{"y": ""}, {"y": "—"}]))
    results = analysis.analyze(cleaned.clean, threshold=1)
    row = results["group_summary"].iloc[0]
    assert np.isnan(row["mean_y"]) and np.isnan(row["median_y"])
    assert row["above_count"] == 0
    assert results["numpy_summary"] == {"mean_y": None, "std_y": None}
    assert results["correlation"]["overall"]["status"] == "insufficient_data"


# --- Кореляція -----------------------------------------------------------


def test_perfect_negative_correlation():
    result = analysis.pearson(pd.Series([1.0, 2.0, 3.0]), pd.Series([3.0, 2.0, 1.0]))
    assert result["status"] == "ok"
    assert result["r"] == pytest.approx(-1.0)


def test_constant_column_gives_constant_input():
    result = analysis.pearson(pd.Series([5.0, 5.0, 5.0]), pd.Series([1.0, 2.0, 3.0]))
    assert result == {"pairs": 3, "r": None, "status": "constant_input"}


def test_pairs_are_selected_by_one_mask():
    x = pd.Series([1.0, np.nan, 3.0, 4.0])
    y = pd.Series([2.0, 5.0, np.nan, 8.0])
    assert analysis.pearson(x, y)["pairs"] == 2


# --- Повний запуск -------------------------------------------------------


def test_full_run_on_variant_data(tmp_path):
    out = tmp_path / "run"
    assert main.main(["--input-dir", str(DATA_DIR), "--output-dir", str(out)]) == 0
    assert sorted(p.name for p in out.iterdir()) == sorted(main.OUTPUT_FILES)
    summary = json.loads((out / "summary.json").read_text(encoding="utf-8"))
    assert summary["quality"] == {
        "raw_count": 40,
        "rejected_count": 4,
        "duplicate_count": 2,
        "clean_count": 34,
        "missing_y_count": 2,
    }
    assert summary["correlation"]["overall"]["pairs"] == 32
    assert summary["correlation"]["by_group"]["group-4"]["status"] == "constant_input"
    groups = pd.read_csv(out / "group_summary.csv")
    assert groups["rows"].tolist() == [9, 9, 8, 8]
    assert groups["known_y"].tolist() == [8, 8, 8, 8]


def test_non_empty_output_dir_is_not_overwritten(tmp_path, capsys):
    (tmp_path / "keep.txt").write_text("old", encoding="utf-8")
    code = main.main(["--input-dir", str(DATA_DIR), "--output-dir", str(tmp_path)])
    assert code != 0
    assert "непорожній" in capsys.readouterr().err
    assert [p.name for p in tmp_path.iterdir()] == ["keep.txt"]


def test_missing_input_file_fails_without_writing(tmp_path, capsys):
    out = tmp_path / "out"
    code = main.main(["--input-dir", str(tmp_path), "--output-dir", str(out)])
    assert code != 0
    assert "не знайдено" in capsys.readouterr().err
    assert not out.exists()


def test_invalid_utf8_fails(tmp_path, capsys):
    (tmp_path / "page_1.html").write_bytes(b"\xff\xfe\x00bad")
    (tmp_path / "page_2.html").write_text(page(card()), encoding="utf-8")
    code = main.main(
        ["--input-dir", str(tmp_path), "--output-dir", str(tmp_path / "o")]
    )
    assert code != 0
    assert "UTF-8" in capsys.readouterr().err
