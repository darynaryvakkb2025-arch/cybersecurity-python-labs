import pandas as pd
import pytest

from labs.lab05.analysis import analyze_dataset, clean_records
from labs.lab05.parsing import parse_page


def test_parse_html_ignores_outside_elements() -> None:
    html = """
    <html>
      <body>
        <article class="measurement" data-id="OUTSIDE-1">
          <time datetime="2026-10-01">2026-10-01</time>
          <span class="group">group-1</span>
          <span class="x">10</span>
          <span class="y">100</span>
        </article>
        <main id="measurements">
          <article class="measurement featured" data-id="V04-001">
            <h2>Course <span>1</span></h2>
            <time datetime="2026-10-19">Date: 2026-10-19</time>
            <span class="group"> group-1 </span>
            <span class="x"> 12 </span>
            <span class="y"> 4500,50 </span>
          </article>
        </main>
      </body>
    </html>
    """
    records = parse_page(html, "page_1.html")
    assert len(records) == 1
    assert records[0]["record_id"] == "V04-001"
    assert records[0]["x"] == "12"
    assert records[0]["y"] == "4500,50"


def test_cleaning_comma_missing_and_invalid_y() -> None:
    raw_df = pd.DataFrame(
        [
            {
                "source_file": "page_1.html",
                "card_index": 1,
                "record_id": "ID-1",
                "observed_at": "2026-10-01",
                "group": "group-1",
                "x": "10,5",
                "y": "5200,75",
            },
            {
                "source_file": "page_1.html",
                "card_index": 2,
                "record_id": "ID-2",
                "observed_at": "2026-10-02",
                "group": "group-2",
                "x": "20",
                "y": "",
            },
            {
                "source_file": "page_1.html",
                "card_index": 3,
                "record_id": "ID-3",
                "observed_at": "2026-10-03",
                "group": "group-3",
                "x": "15",
                "y": "abc",
            },
        ]
    )
    clean_df, rejected_df, quality = clean_records(raw_df)
    assert quality["clean_count"] == 2
    assert quality["rejected_count"] == 1
    assert quality["missing_y_count"] == 1
    assert clean_df.loc[0, "x"] == pytest.approx(10.5)
    assert clean_df.loc[0, "y"] == pytest.approx(5200.75)
    assert pd.isna(clean_df.loc[1, "y"])
    assert rejected_df.loc[0, "record_id"] == "ID-3"


def test_duplicate_id_keeps_first_valid() -> None:
    raw_df = pd.DataFrame(
        [
            {
                "source_file": "page_1.html",
                "card_index": 1,
                "record_id": "DUP-1",
                "observed_at": "2026-10-01",
                "group": "group-1",
                "x": "10",
                "y": "1000",
            },
            {
                "source_file": "page_2.html",
                "card_index": 5,
                "record_id": "DUP-1",
                "observed_at": "2026-10-02",
                "group": "group-1",
                "x": "99",
                "y": "9999",
            },
        ]
    )
    clean_df, _, quality = clean_records(raw_df)
    assert quality["clean_count"] == 1
    assert quality["duplicate_count"] == 1
    assert clean_df.loc[0, "source_file"] == "page_1.html"
    assert clean_df.loc[0, "y"] == pytest.approx(1000.0)


def test_control_example_section_6_2() -> None:
    raw_df = pd.DataFrame(
        [
            {
                "source_file": "page_1.html",
                "card_index": 1,
                "record_id": "C-1",
                "observed_at": "2026-10-01",
                "group": "group-1",
                "x": "1",
                "y": "10",
            },
            {
                "source_file": "page_1.html",
                "card_index": 2,
                "record_id": "C-2",
                "observed_at": "2026-10-02",
                "group": "group-1",
                "x": "2",
                "y": "",
            },
            {
                "source_file": "page_1.html",
                "card_index": 3,
                "record_id": "C-3",
                "observed_at": "2026-10-03",
                "group": "group-1",
                "x": "3",
                "y": "30",
            },
        ]
    )
    clean_df, _, quality = clean_records(raw_df)
    group_df, summary = analyze_dataset(clean_df, quality, variant=4, threshold=30)

    assert group_df.loc[0, "rows"] == 3
    assert group_df.loc[0, "known_y"] == 2
    assert group_df.loc[0, "missing_y"] == 1
    assert group_df.loc[0, "mean_y"] == pytest.approx(20.0)
    assert group_df.loc[0, "median_y"] == pytest.approx(20.0)
    assert group_df.loc[0, "above_count"] == 1

    assert summary["numpy_summary"]["mean_y"] == pytest.approx(20.0)
    assert summary["numpy_summary"]["std_y"] == pytest.approx(10.0)
    assert summary["correlation"]["overall"]["status"] == "insufficient_data"
    assert summary["correlation"]["overall"]["r"] is None


def test_perfect_negative_correlation() -> None:
    raw_df = pd.DataFrame(
        [
            {
                "source_file": "page_1.html",
                "card_index": i,
                "record_id": f"N-{i}",
                "observed_at": f"2026-10-0{i}",
                "group": "group-1",
                "x": str(x),
                "y": str(y),
            }
            for i, (x, y) in enumerate([(1, 3), (2, 2), (3, 1)], start=1)
        ]
    )
    clean_df, _, quality = clean_records(raw_df)
    _, summary = analyze_dataset(clean_df, quality, variant=4, threshold=5000)

    assert summary["correlation"]["overall"]["status"] == "ok"
    assert summary["correlation"]["overall"]["r"] == pytest.approx(-1.0)
