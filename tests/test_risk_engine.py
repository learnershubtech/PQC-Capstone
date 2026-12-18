from decimal import Decimal

import pytest

from app.risk_engine import DEFAULT_WEIGHTS, RiskConfigError, assess, classify, validate_weights


def run(lifetime, sens, exp, crit, cx=0):
    return assess(
        data_lifetime=lifetime, sensitivity=sens, exposure=exp,
        crypto_criticality=crit, migration_complexity=cx,
    )


@pytest.mark.parametrize(
    "args, score, category",
    [
        ((90, 95, 90, 95, 70), "92.25", "Critical"),  # PAY-API-001
        ((100, 100, 40, 90, 85), "86.50", "Critical"),  # CUST-DB-001
        ((50, 70, 60, 50, 40), "58.00", "Medium"),  # HR-APP-001
        ((10, 20, 30, 20, 20), "18.50", "Low"),  # DEV-APP-001
    ],
)
def test_sample_assets_match_expected_scores(args, score, category):
    result = run(*args)
    assert result.score == Decimal(score)
    assert result.category == category


@pytest.mark.parametrize(
    "score, category",
    [("100", "Critical"), ("80", "Critical"), ("79.99", "High"), ("60", "High"),
     ("59.99", "Medium"), ("40", "Medium"), ("39.99", "Low"), ("0", "Low")],
)
def test_category_boundaries(score, category):
    assert classify(Decimal(score)) == category


def test_migration_complexity_does_not_change_score():
    assert run(50, 50, 50, 50, 0).score == run(50, 50, 50, 50, 100).score


def test_complexity_changes_recommendation_not_category():
    low = run(90, 95, 90, 95, 10)
    high = run(90, 95, 90, 95, 90)
    assert low.category == high.category == "Critical"
    assert low.recommended_action != high.recommended_action


def test_explanation_shows_arithmetic_and_disclaimer():
    text = run(90, 95, 90, 95, 70).explanation
    assert "92.25" in text and "project-defined" in text and "NIST" in text


def test_weights_must_sum_to_one():
    bad = {**DEFAULT_WEIGHTS, "exposure": Decimal("0.30")}
    with pytest.raises(RiskConfigError):
        validate_weights(bad)


def test_custom_weights_are_applied():
    w = {"data_lifetime": Decimal("0.25"), "sensitivity": Decimal("0.25"),
         "exposure": Decimal("0.25"), "crypto_criticality": Decimal("0.25")}
    result = assess(data_lifetime=100, sensitivity=0, exposure=0, crypto_criticality=0,
                    migration_complexity=0, weights=w)
    assert result.score == Decimal("25.00")


def test_out_of_range_input_rejected():
    with pytest.raises(RiskConfigError):
        run(101, 0, 0, 0)
