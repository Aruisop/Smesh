"""
Anomaly Detection Model — Isolation Forest trained on NSL-KDD.

Trains, evaluates, and exports the model for use by the anomaly detection service.
"""

import os
import hashlib
import json
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.metrics import classification_report, roc_auc_score
import joblib

from dataset import download_dataset, preprocess_and_scale

MODEL_DIR = os.path.join(os.path.dirname(__file__), "models")
MODEL_ARTIFACT_VERSION = "iforest-nsl-kdd-v2"
FEATURE_SCHEMA_VERSION = "nsl-kdd-observable-v2"
SCORE_SEMANTICS = "logistic transform of Isolation Forest decision margin; not a probability"


def file_sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def decision_margin_to_score(raw_margin, scale):
    """Map the model boundary to 0.5 while preserving non-probabilistic semantics."""
    safe_scale = max(float(scale), 1e-6)
    scaled = np.clip(float(raw_margin) / safe_scale, -60.0, 60.0)
    return float(1.0 / (1.0 + np.exp(scaled)))


def train_model():
    """Train Isolation Forest on NSL-KDD data."""
    os.makedirs(MODEL_DIR, exist_ok=True)

    # Download and preprocess
    train_path, test_path = download_dataset()
    X_train, y_train, X_test, y_test, feature_cols = preprocess_and_scale(train_path, test_path)

    # Train only on normal traffic to learn "normal" pattern
    normal_mask = y_train == 0
    X_train_normal = X_train[normal_mask]

    print(f"[Model] Training Isolation Forest on {len(X_train_normal)} normal samples...")

    model = IsolationForest(
        n_estimators=200,
        max_samples=min(10000, len(X_train_normal)),
        contamination=0.1,
        max_features=0.8,
        random_state=42,
        n_jobs=-1,
    )
    model.fit(X_train_normal)

    # Calibrate a stable display transform around the model's decision boundary.
    normal_margins = model.decision_function(X_train_normal)
    calibration = {
        "method": "logistic-decision-margin-v1",
        "scale": max(float(np.std(normal_margins)), 1e-6),
        "boundary_score": 0.5,
        "semantics": SCORE_SEMANTICS,
    }

    # Save the complete inference artifact set.
    model_path = os.path.join(MODEL_DIR, "isolation_forest.joblib")
    joblib.dump(model, model_path)
    joblib.dump(calibration, os.path.join(MODEL_DIR, "score_calibration.joblib"))
    print(f"[Model] Model saved to {model_path}")

    # Evaluate on test set
    metrics = evaluate_model(model, X_test, y_test, calibration)

    metadata = {
        "artifact_version": MODEL_ARTIFACT_VERSION,
        "model_name": "isolation-forest-nsl-kdd",
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "score_semantics": SCORE_SEMANTICS,
        "training_seed": 42,
        "training_normal_samples": int(len(X_train_normal)),
        "feature_count": int(len(feature_cols)),
        "feature_columns": list(feature_cols),
        "dataset_sha256": {
            "train": file_sha256(train_path),
            "test": file_sha256(test_path),
        },
        "model_parameters": model.get_params(),
        "calibration": calibration,
        "evaluation": metrics,
    }
    with open(os.path.join(MODEL_DIR, "model_metadata.json"), "w", encoding="utf-8") as handle:
        json.dump(metadata, handle, indent=2, sort_keys=True)

    return model


def evaluate_model(model, X_test, y_test, calibration):
    """Evaluate model on test data."""
    # Isolation Forest: -1 = anomaly, 1 = normal
    raw_predictions = model.predict(X_test)
    # Convert: anomaly=-1 -> 1 (attack), normal=1 -> 0 (normal)
    predictions = (raw_predictions == -1).astype(int)

    # Apply the same score transform used during live inference.
    raw_scores = model.decision_function(X_test)
    anomaly_scores = np.array([
        decision_margin_to_score(raw_score, calibration["scale"])
        for raw_score in raw_scores
    ])

    print("\n[Model] === Evaluation Results ===")
    report = classification_report(
        y_test,
        predictions,
        target_names=["Normal", "Attack"],
        output_dict=True,
        zero_division=0,
    )
    print(classification_report(
        y_test,
        predictions,
        target_names=["Normal", "Attack"],
        zero_division=0,
    ))

    auc = None
    try:
        auc = roc_auc_score(y_test, anomaly_scores)
        print(f"[Model] ROC AUC Score: {auc:.4f}")
    except Exception as e:
        print(f"[Model] Could not compute AUC: {e}")
    return {
        "roc_auc": None if auc is None else float(auc),
        "normal_precision": float(report["Normal"]["precision"]),
        "normal_recall": float(report["Normal"]["recall"]),
        "attack_precision": float(report["Attack"]["precision"]),
        "attack_recall": float(report["Attack"]["recall"]),
        "accuracy": float(report["accuracy"]),
    }


def load_model():
    """Load trained model, scaler, and feature columns."""
    paths = {
        "model": os.path.join(MODEL_DIR, "isolation_forest.joblib"),
        "scaler": os.path.join(MODEL_DIR, "scaler.joblib"),
        "features": os.path.join(MODEL_DIR, "feature_cols.joblib"),
        "categories": os.path.join(MODEL_DIR, "categorical_maps.joblib"),
        "calibration": os.path.join(MODEL_DIR, "score_calibration.joblib"),
        "metadata": os.path.join(MODEL_DIR, "model_metadata.json"),
    }

    metadata = None
    if os.path.exists(paths["metadata"]):
        with open(paths["metadata"], "r", encoding="utf-8") as handle:
            metadata = json.load(handle)

    if any(not os.path.exists(path) for path in paths.values()) or not metadata or metadata.get("artifact_version") != MODEL_ARTIFACT_VERSION:
        print("[Model] Complete v2 artifact set not found. Training now...")
        train_model()
        with open(paths["metadata"], "r", encoding="utf-8") as handle:
            metadata = json.load(handle)

    model = joblib.load(paths["model"])
    scaler = joblib.load(paths["scaler"])
    feature_cols = joblib.load(paths["features"])
    category_maps = joblib.load(paths["categories"])
    calibration = joblib.load(paths["calibration"])

    return model, scaler, feature_cols, category_maps, calibration, metadata


def score_log_entry(model, scaler, log_features, calibration):
    """
    Score a single log entry.

    Args:
        model: Trained Isolation Forest
        scaler: Fitted MinMaxScaler
        log_features: numpy array of feature values (already in correct order)

    Returns:
        anomaly_score: float between 0 and 1 (higher = more anomalous)
        is_anomalous: bool
    """
    features_scaled = scaler.transform(log_features.reshape(1, -1))
    raw_score = model.decision_function(features_scaled)[0]
    prediction = model.predict(features_scaled)[0]

    anomaly_score = decision_margin_to_score(raw_score, calibration["scale"])

    is_anomalous = bool(prediction == -1)

    return round(anomaly_score, 4), is_anomalous


if __name__ == "__main__":
    train_model()
