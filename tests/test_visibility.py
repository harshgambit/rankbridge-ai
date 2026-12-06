import pytest

from rankbridge.visibility import build_visibility_report


def test_gsc_query_export_aggregates_metrics_with_impression_weighting():
    csv_text = """Top queries,Clicks,Impressions,CTR,Position
rankbridge,10,100,10%,2
seo audit,5,50,10%,6
rankbridge,5,100,5%,4
"""
    report = build_visibility_report(csv_text)
    assert report.dimension == "query"
    assert report.rows_imported == 3
    assert report.clicks == 20
    assert report.impressions == 250
    assert report.ctr == pytest.approx(0.08)
    assert report.average_position == pytest.approx((2*100 + 6*50 + 4*100) / 250)
    assert report.top_dimensions[0].value == "rankbridge"
    assert report.top_dimensions[0].clicks == 15


def test_gsc_page_export_is_supported():
    report = build_visibility_report(
        "Page,Clicks,Impressions,CTR,Position\nhttps://example.com/,3,30,10%,1.5\n"
    )
    assert report.dimension == "page"
    assert report.top_dimensions[0].value == "https://example.com/"


def test_invalid_rows_are_reported_without_corrupting_totals():
    report = build_visibility_report(
        "Query,Clicks,Impressions,Position\nok,2,20,3\nbad,nope,4,2\n"
    )
    assert report.rows_imported == 1
    assert report.rows_rejected == 1
    assert any("invalid clicks" in warning for warning in report.warnings)


def test_missing_dimensions_or_required_columns_are_rejected():
    with pytest.raises(ValueError, match="query or page"):
        build_visibility_report("Clicks,Impressions,Position\n1,10,2\n")
    with pytest.raises(ValueError, match="missing required"):
        build_visibility_report("Query,Clicks,Position\na,1,2\n")
