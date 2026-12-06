"""Import Google Search Console performance CSV exports.

These are observed search-performance metrics, kept separate from heuristic audit scores.
"""
import csv
import io
from collections import defaultdict
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field


class VisibilityRow(BaseModel):
    date: str | None = None
    query: str | None = None
    page: str | None = None
    clicks: float = Field(ge=0)
    impressions: float = Field(ge=0)
    ctr: float = Field(ge=0, le=1)
    position: float = Field(ge=0)


class DimensionSummary(BaseModel):
    value: str
    clicks: float
    impressions: float
    ctr: float
    average_position: float


class VisibilityReport(BaseModel):
    source: str = "Google Search Console CSV export"
    dimension: str
    rows_imported: int
    rows_rejected: int = 0
    clicks: float
    impressions: float
    ctr: float
    average_position: float
    top_dimensions: list[DimensionSummary] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


def _number(value: Any, field: str, line: int) -> float:
    raw = str(value or "").strip().replace(",", "").replace("%", "")
    if not raw:
        raise ValueError(f"line {line}: missing {field}")
    try:
        number = float(raw)
    except ValueError as exc:
        raise ValueError(f"line {line}: invalid {field}") from exc
    if number < 0:
        raise ValueError(f"line {line}: {field} cannot be negative")
    return number


def _header_map(headers: list[str]) -> dict[str, str]:
    normalized = {header.strip().lower(): header for header in headers if header}
    aliases = {
        "clicks": ("clicks",),
        "impressions": ("impressions",),
        "position": ("position", "average position", "avg. position"),
        "ctr": ("ctr", "click-through rate"),
        "query": ("query", "top queries", "search query"),
        "page": ("page", "top pages", "landing page", "url"),
        "date": ("date",),
    }
    result = {}
    for field, choices in aliases.items():
        for choice in choices:
            if choice in normalized:
                result[field] = normalized[choice]
                break
    for required in ("clicks", "impressions", "position"):
        if required not in result:
            raise ValueError(f"CSV is missing required '{required}' column.")
    if "query" not in result and "page" not in result:
        raise ValueError("CSV must contain a query or page dimension column.")
    return result


def build_visibility_report(csv_text: str) -> VisibilityReport:
    reader = csv.DictReader(io.StringIO(csv_text.lstrip("\ufeff")))
    if not reader.fieldnames:
        raise ValueError("CSV is empty or has no header row.")
    columns = _header_map(reader.fieldnames)
    dimension = "query" if "query" in columns else "page"
    groups: dict[str, list[float]] = defaultdict(lambda: [0.0, 0.0, 0.0])
    total_clicks = total_impressions = weighted_position = 0.0
    imported = rejected = 0
    warnings: list[str] = []

    for line, row in enumerate(reader, start=2):
        try:
            clicks = _number(row.get(columns["clicks"]), "clicks", line)
            impressions = _number(row.get(columns["impressions"]), "impressions", line)
            position = _number(row.get(columns["position"]), "position", line)
            value = str(row.get(columns[dimension]) or "").strip()
            if not value:
                raise ValueError(f"line {line}: missing {dimension}")
            total_clicks += clicks
            total_impressions += impressions
            weighted_position += position * impressions
            groups[value][0] += clicks
            groups[value][1] += impressions
            groups[value][2] += position * impressions
            imported += 1
        except ValueError as exc:
            rejected += 1
            if len(warnings) < 20:
                warnings.append(str(exc))

    if imported == 0:
        raise ValueError("No valid performance rows found in the CSV.")
    if rejected:
        warnings.append(f"{rejected} row(s) were rejected; inspect the row-level warnings above.")
    top = []
    for value, (clicks, impressions, position_sum) in sorted(
        groups.items(), key=lambda item: item[1][1], reverse=True
    )[:20]:
        top.append(DimensionSummary(
            value=value,
            clicks=clicks,
            impressions=impressions,
            ctr=clicks / impressions if impressions else 0.0,
            average_position=position_sum / impressions if impressions else 0.0,
        ))
    return VisibilityReport(
        dimension=dimension,
        rows_imported=imported,
        rows_rejected=rejected,
        clicks=total_clicks,
        impressions=total_impressions,
        ctr=total_clicks / total_impressions if total_impressions else 0.0,
        average_position=weighted_position / total_impressions if total_impressions else 0.0,
        top_dimensions=top,
        warnings=warnings,
    )


def import_visibility_csv(path: str | Path) -> VisibilityReport:
    source = Path(path)
    report = build_visibility_report(source.read_text(encoding="utf-8-sig"))
    report.source = f"CSV import: {source.name}"
    return report
