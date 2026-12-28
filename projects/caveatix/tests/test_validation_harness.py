"""Pytest bridge to the HDD validation harness (skips when HDD is not mounted)."""

import pytest

from caveatix.engine import GateEngine
from tools.validate_harness import TEST_CASES, _registry, run_case


@pytest.mark.parametrize("case_id", sorted(_registry()))
def test_hdd_case(case_id):
    spec = _registry()[case_id]
    if not (TEST_CASES / spec.filename).is_file():
        pytest.skip(f"HDD test case not present: {TEST_CASES / spec.filename}")
    report = run_case(spec, GateEngine(dynamic=True))
    assert report["ok"], f"{case_id} failed: {report.get('failures')}"
