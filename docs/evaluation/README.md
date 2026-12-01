# APIShield Controlled Laboratory Evaluation

## Experimental design

APIShield was evaluated against paired vulnerable and fixed
synthetic API laboratories.

Ground truth was verified using direct HTTP requests through
Python's standard-library HTTP client without invoking the
APIShield scanner.

The evaluation covered 18 check-level cases:
nine positive and nine negative laboratory conditions.

## Results

| Metric | Result |
|---|---:|
| Candidate cases | 18 |
| Classified cases | 17 |
| Unresolved cases | 1 |
| True positives | 9 |
| True negatives | 8 |
| False positives | 0 |
| False negatives | 0 |
| Conditional accuracy | 100% |
| Precision | 100% |
| Recall | 100% |
| F1 score | 1.00 |
| Specificity | 100% |
| Classification coverage | 94.44% |
| Confirmed positive findings | 4 |
| Possible positive findings | 5 |

The fixed-laboratory BFLA outcome was inconclusive and was
excluded from the confusion matrix.

Possible findings were included in finding-presence
classification, but were not represented as confirmed findings.

## Mitigation verification

Direct HTTP verification established that all nine tested
weakness conditions were absent in the fixed laboratory.

Object-level authorization:
the owner received HTTP 200, while the unauthorized
ordinary account received HTTP 404.

Function-level authorization:
the administrator received HTTP 200, while the ordinary
account received HTTP 403.

Rate-limit verification:

| Laboratory | Attempts | HTTP 401 | HTTP 429 |
|---|---:|---:|---:|
| Vulnerable | 25 | 25 | 0 |
| Fixed | 25 | 10 | 15 |

## Limitations

- This is a controlled synthetic benchmark, not an external
  or blinded benchmark.
- The laboratories were also used during scanner development.
- Conditional accuracy excludes the inconclusive case.
- Authentication enforcement does not demonstrate disclosure
  of an authenticated identity.
- Rate-limit conclusions apply only to the tested threshold.
- Banner and header observations represent security hygiene.
- Some finding types share scanner check records.
- JWT validation is restricted to the dedicated local JWT lab.
- Universal vulnerability detection accuracy is not claimed.

## Reproducibility

The classification table and machine-readable metrics
are provided in this directory.

The recorded results describe the pre-final-correction
evaluation snapshot and must not be attributed to a later
container image without appropriate validation.
