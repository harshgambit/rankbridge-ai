from pydantic import ValidationError
import pytest

from rankbridge.audit import AuditOptions


def test_audit_options_defaults_are_bounded():
    options = AuditOptions()
    assert options.max_pages == 30
    assert options.max_depth == 2
    assert options.discover_sitemaps is True


@pytest.mark.parametrize("kwargs", [
    {"max_pages": 0}, {"max_pages": 501},
    {"max_depth": -1}, {"max_depth": 11},
    {"timeout": 0.5}, {"timeout": 61},
])
def test_audit_options_reject_unsafe_or_unbounded_values(kwargs):
    with pytest.raises(ValidationError):
        AuditOptions(**kwargs)
