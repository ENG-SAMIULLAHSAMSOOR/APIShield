"""Classification metrics for APIShield research evaluation."""

def calculate_metrics(tp, tn, fp, fn):
    counts = (tp, tn, fp, fn)

    if any(type(x) is not int or x < 0 for x in counts):
        raise ValueError("Counts must be non-negative integers")

    def divide(a, b):
        return a / b if b else None

    total = tp + tn + fp + fn

    precision = divide(tp, tp + fp)
    recall = divide(tp, tp + fn)
    specificity = divide(tn, tn + fp)
    accuracy = divide(tp + tn, total)
    f1 = divide(2 * tp, 2 * tp + fp + fn)

    return {
        "TP": tp,
        "TN": tn,
        "FP": fp,
        "FN": fn,
        "Total": total,
        "Accuracy": accuracy,
        "Precision": precision,
        "Recall": recall,
        "F1": f1,
        "Specificity": specificity,
        "False_Positive_Rate": divide(fp, fp + tn),
        "False_Negative_Rate": divide(fn, fn + tp),
        "Confusion_Matrix": [
            [tn, fp],
            [fn, tp]
        ]
    }
