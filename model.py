"""
model.py - Machine Learning Engine for SENTINEL AI.

Trains a Random Forest classifier to detect network intrusions,
evaluates performance on unseen data, and persists the model with joblib.
"""

import logging
from typing import Tuple, Dict, List, Optional, Any

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    classification_report,
)

from .utils import save_artifact, load_artifact, setup_logging

logger = setup_logging()


def train_random_forest(
    X_train: pd.DataFrame,
    y_train: pd.Series,
    n_estimators: int = 100,
    max_depth: Optional[int] = None,
    random_state: int = 42,
    class_weight: Optional[str] = "balanced",
) -> RandomForestClassifier:
    """
    Train a Random Forest classifier.

    Beginner: Imagine a forest of 100 decision trees. Each tree looks at the
    network traffic and votes "benign" or "malicious". The final answer is
    whichever vote wins the majority.

    Parameters
    ----------
    X_train : pd.DataFrame
        Training features (cleaned network traffic metrics).
    y_train : pd.Series
        Training labels (encoded numbers: 0 = BENIGN, 1 = attack, etc.).
    n_estimators : int
        Number of trees in the forest. More trees usually = better accuracy,
        but slower training.
    max_depth : int or None
        How deep each tree can grow. None means grow until leaves are pure.
    random_state : int
        Seed for reproducibility. Same seed = same result every time.
    class_weight : str or None
        "balanced" tells the model to pay extra attention to rare attack
        classes so it does not ignore them in favor of the common BENIGN class.

    Returns
    -------
    RandomForestClassifier
        The trained model object.
    """
    logger.info(f"Training Random Forest with {n_estimators} trees...")

    model = RandomForestClassifier(
        n_estimators=n_estimators,
        max_depth=max_depth,
        random_state=random_state,
        class_weight=class_weight,
        n_jobs=-1,  # use all available CPU cores
    )

    model.fit(X_train, y_train)
    logger.info("Training complete.")
    return model


def evaluate_model(
    model: RandomForestClassifier,
    X_test: pd.DataFrame,
    y_test: pd.Series,
    target_names: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """
    Evaluate the trained model on unseen test data.

    Beginner: We check how well the model performs on data it has NEVER seen.
    We report:
    - Accuracy: overall correctness
    - Precision: when it says "attack", how often is it right?
    - Recall: of all real attacks, how many did it catch?
    - F1-score: balance between precision and recall.
    - Confusion Matrix: a table of correct vs wrong predictions.

    Returns a dictionary with metrics, the confusion matrix, and predictions.
    """
    logger.info("Evaluating model on test data...")
    y_pred = model.predict(X_test)

    metrics = {
        "accuracy": accuracy_score(y_test, y_pred),
        "precision": precision_score(
            y_test, y_pred, average="weighted", zero_division=0
        ),
        "recall": recall_score(
            y_test, y_pred, average="weighted", zero_division=0
        ),
        "f1_score": f1_score(
            y_test, y_pred, average="weighted", zero_division=0
        ),
    }

    conf_matrix = confusion_matrix(y_test, y_pred)
    report = classification_report(
        y_test, y_pred, target_names=target_names, zero_division=0, output_dict=True
    )

    logger.info(f"Evaluation complete. Accuracy: {metrics['accuracy']:.4f}")
    return {
        "metrics": metrics,
        "confusion_matrix": conf_matrix,
        "classification_report": report,
        "y_pred": y_pred,
    }


def save_model(model: RandomForestClassifier, path: str) -> None:
    """Save the trained model to disk using joblib."""
    save_artifact(model, path)
    logger.info(f"Model saved to {path}")


def load_model(path: str) -> RandomForestClassifier:
    """Load a previously saved model from disk."""
    model = load_artifact(path)
    logger.info(f"Model loaded from {path}")
    return model


def predict_with_confidence(
    model: RandomForestClassifier, X: pd.DataFrame
) -> Tuple[np.ndarray, np.ndarray]:
    """
    Predict class labels and confidence scores.

    Returns
    -------
    predictions : np.ndarray
        Predicted class (encoded integers).
    probabilities : np.ndarray
        Confidence scores for each class. Shape: (n_samples, n_classes).
    """
    predictions = model.predict(X)
    probabilities = model.predict_proba(X)
    return predictions, probabilities


def get_feature_importance(
    model: RandomForestClassifier, feature_names: List[str], top_n: int = 10
) -> pd.DataFrame:
    """
    Extract which traffic features mattered most to the model.

    Random Forest calculates importance by measuring how much each feature
    reduces impurity (mixing of classes) across all trees.

    Returns a DataFrame sorted by importance (descending).
    """
    importances = model.feature_importances_
    importance_df = pd.DataFrame({
        "feature": feature_names,
        "importance": importances,
    }).sort_values(by="importance", ascending=False).reset_index(drop=True)

    return importance_df.head(top_n)


# -------------------------------------------------------------------------
# Example usage (only runs if you execute this file directly)
# -------------------------------------------------------------------------
if __name__ == "__main__":
    print("This module is meant to be imported by app.py or a training script.")
    print("Example:")
    print("  from src.model import train_random_forest, evaluate_model, save_model")