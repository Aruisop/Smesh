# Model card: Isolation Forest NSL-KDD v2

- **Artifact version:** `iforest-nsl-kdd-v2`
- **Feature schema:** `nsl-kdd-observable-v2`
- **Status:** Implemented on `next-generation-smesh`; experimental for decision support
- **Owner:** Sentinel Mesh anomaly-detection service
- **Training seed:** `42`
- **Approval:** Development evaluation only; not approved for autonomous blocking

## Intended use

The model provides an anomaly baseline for the deterministic threat engine. It
ranks how unusual a mapped network observation is relative to the normal
NSL-KDD training subset. It is one input to prioritization, not a verdict that an
event is malicious.

Do not use it as a calibrated attack probability, a compliance control, a
standalone zero-day detector, or evidence that O-RAN traffic was validated on a
representative telecom dataset.

## Data

| Split | Samples | SHA-256 |
|---|---:|---|
| KDDTrain+ | 125,973 | `1b86d2f957b33082081bba410fe129b475efebcc13c9014c3f447c8271aadf95` |
| KDDTest+ | 22,544 | `fa46b0935342616aa83b7c2578db355b6a7aaabbc492248172c7a1e8b7ab8f84` |

The model is fitted only on the 67,343 records labeled normal in KDDTrain+.
Download code verifies both source-file hashes before preprocessing. The URLs and
hashes are implementation inputs and must change together through review.

## Feature construction

The selected 21 fields are a subset of NSL-KDD. Training fits deterministic maps
for `protocol_type`, `service`, and `flag`; test and live inference reuse those
same saved maps. An unseen value becomes `-1` rather than receiving a newly fitted
or hard-coded category number.

The live mapping uses observable fields only:

- packet size approximates source/destination byte counts;
- request rate approximates connection/window counts;
- failed authentication contributes to failure-related values;
- protocol and destination port map to NSL-KDD categories;
- unavailable connection/window fields use documented neutral defaults.

The simulator's `event_type` is not an ML input. It remains available to the
separate deterministic rules stage. This separation prevents the model from
“discovering” an answer already assigned by the scenario generator.

## Model and scoring

The model is a 200-tree Isolation Forest with `random_state=42`, trained on the
normal subset. Scikit-learn's decision boundary is zero: positive margins are
more normal and negative margins more anomalous.

The UI score is:

```text
score = 1 / (1 + exp(decision_margin / normal_margin_standard_deviation))
```

Therefore the model boundary maps to `0.5`, increasingly anomalous margins map
toward `1`, and increasingly normal margins map toward `0`. This is a bounded
decision-margin transform, not a probability. The calibration scale is stored in
`score_calibration.joblib` and the same function is used in evaluation and live
inference.

## Recorded evaluation

Training run performed on 2026-08-19 with the pinned Python dependency set:

| Metric | Value |
|---|---:|
| Accuracy | 0.8357 |
| ROC AUC | 0.9471 |
| Attack precision | 0.9145 |
| Attack recall | 0.7849 |
| Normal precision | 0.7605 |
| Normal recall | 0.9030 |

These values describe the named NSL-KDD test split only. They do not measure
modern enterprise traffic, encrypted application behavior, SCTP, NGAP, NAS, RRC,
5G slices, or live O-RAN infrastructure.

## Artifact set

The service refuses to mix legacy and v2 artifacts. A complete load requires:

- `isolation_forest.joblib`;
- `scaler.joblib`;
- `feature_cols.joblib`;
- `categorical_maps.joblib`;
- `score_calibration.joblib`;
- `model_metadata.json` with the expected artifact version.

If the set is missing or its version is wrong, the service retrains rather than
silently combining incompatible transforms.

## Known limitations and risks

- NSL-KDD is an old benchmark with substantial domain shift from contemporary
  networks and O-RAN control/user planes.
- Several NSL-KDD window features cannot be reconstructed from one generated
  event; v3 should derive them from deterministic time windows.
- Unknown SCTP and telecom services correctly map to `-1`, but the model was not
  trained to interpret rich 5G protocol context.
- Isolation Forest contamination and downstream severity thresholds require
  scenario and false-positive calibration against a representative validation set.
- Synthetic generator distributions are not evidence of production performance.
- Dataset URLs are third-party mirrors; hashes provide integrity, not provenance
  or licensing approval.

## Monitoring and next gates

Before promotion beyond experimental decision support:

1. Add deterministic window-feature fixtures.
2. Add a separately labeled telecom evaluation track.
3. Measure false positives and recall by scenario and event domain.
4. Monitor input unknown-category rate, feature drift, score drift, and alert-rate
   changes against a versioned baseline.
5. Store model approval, training environment, dependency lock, artifact hashes,
   and reviewer identity in a durable registry.
6. Run champion/challenger replay without overwriting historical decisions.
