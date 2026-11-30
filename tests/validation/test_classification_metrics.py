import pytest
from backend.evaluation.metrics import calculate_metrics


def test_perfect_classification():
    m = calculate_metrics(9, 9, 0, 0)
    assert m["Accuracy"] == 1.0
    assert m["Precision"] == 1.0
    assert m["Recall"] == 1.0
    assert m["F1"] == 1.0
    assert m["Specificity"] == 1.0


def test_mixed_classification():
    m = calculate_metrics(8, 7, 2, 1)
    assert m["Accuracy"] == pytest.approx(15 / 18)
    assert m["Precision"] == pytest.approx(8 / 10)
    assert m["Recall"] == pytest.approx(8 / 9)
    assert m["Specificity"] == pytest.approx(7 / 9)
    assert m["F1"] == pytest.approx(16 / 19)
    assert m["False_Positive_Rate"] == pytest.approx(2 / 9)
    assert m["False_Negative_Rate"] == pytest.approx(1 / 9)
    assert m["Confusion_Matrix"] == [[7, 2], [1, 8]]


def test_empty_dataset():
    m = calculate_metrics(0, 0, 0, 0)
    assert m["Accuracy"] is None
    assert m["Precision"] is None
    assert m["Recall"] is None


def test_invalid_counts():
    with pytest.raises(ValueError):
        calculate_metrics(-1, 9, 0, 0)
