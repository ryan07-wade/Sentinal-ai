"""
security.py - Security Intelligence Layer for SENTINEL AI.

Converts raw machine-learning predictions into actionable security intelligence:
- Risk scoring (Low / Medium / High)
- Plain-language explanations using feature importance
- Incident report generation and storage
"""

import logging
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
import pandas as pd

from .utils import setup_logging
from .model import get_feature_importance, predict_with_confidence

logger = setup_logging()

# --- Tunable risk thresholds ------------------------------------------------
HIGH_RISK_THRESHOLD = 0.75
MEDIUM_RISK_THRESHOLD = 0.50

REPORTS_DIR = Path("reports")


# -------------------------------------------------------------------------
# 1. RISK SCORING
# -------------------------------------------------------------------------
def classify_risk_level(
    probability: float,
    is_malicious: bool,
) -> Tuple[str, int]:
    """
    Assign a risk level and numeric score (0-100).

    Logic:
    - If traffic is predicted benign -> Low risk.
    - If malicious:
        * probability >= 0.75  -> High
        * 0.50 <= p < 0.75     -> Medium
        * p < 0.50             -> Low (weak malicious signal)
    """
    if not is_malicious:
        return "Low", int(probability * 100)

    score = int(probability * 100)
    if probability >= HIGH_RISK_THRESHOLD:
        return "High", score
    if probability >= MEDIUM_RISK_THRESHOLD:
        return "Medium", score
    return "Low", score


def get_predicted_class_name(
    prediction: int,
    target_mapping: Dict[str, int],
) -> str:
    """
    Reverse-lookup the human-readable class name from the encoded integer.
    Example target_mapping: {"BENIGN": 0, "DoS Hulk": 1, "Port Scan": 2}
    """
    for name, encoded in target_mapping.items():
        if encoded == prediction:
            return name
    return f"Unknown ({prediction})"


def find_benign_encoded(target_mapping: Dict[str, int]) -> Optional[int]:
    """
    Find which encoded integer represents benign traffic.
    Looks for any key containing the word 'benign' (case-insensitive).
    """
    for name, encoded in target_mapping.items():
        if "benign" in name.lower():
            return encoded
    return None


# -------------------------------------------------------------------------
# 2. EXPLANATIONS
# -------------------------------------------------------------------------
def explain_prediction(
    model: Any,
    X_sample: pd.DataFrame,
    feature_names: List[str],
    top_n: int = 5,
) -> str:
    """
    Generate a plain-text explanation for why the model flagged this traffic.

    Uses the Random Forest's built-in feature_importances_ to show which
    traffic metrics matter most overall, then lists the actual values
    observed in this sample for those top features.

    Returns a multi-line string for the dashboard or a report.
    """
    try:
        importance_df = get_feature_importance(model, feature_names, top_n=top_n)
    except Exception as exc:
        logger.warning(f"Could not compute feature importance: {exc}")
        return "Explanation unavailable: model does not expose feature importances."

    lines = ["Why this traffic was flagged:", ""]
    for _, row in importance_df.iterrows():
        feat = row["feature"]
        imp = row["importance"]
        sample_val = "N/A"
        if feat in X_sample.columns:
            try:
                sample_val = X_sample.iloc[0][feat]
            except Exception:
                sample_val = "N/A"
        lines.append(
            f"- {feat}: importance {imp:.3f} | value in this flow: {sample_val}"
        )
    lines.append("")
    lines.append(
        "Note: These are the features the Random Forest uses most across all "
        "trees. Higher importance means the feature helped separate attacks "
        "from benign traffic more often."
    )
    return "\n".join(lines)


def recommended_action(risk_level: str, predicted_class: str) -> str:
    """
    Return a simple recommended response for a security analyst.
    """
    if risk_level == "High":
        return (
            f"BLOCK source immediately. Investigate {predicted_class} alert. "
            f"Escalate to senior analyst."
        )
    if risk_level == "Medium":
        return (
            f"Monitor closely. Rate-limit source if possible. Verify "
            f"{predicted_class} within 30 minutes."
        )
    if predicted_class and predicted_class.lower() != "benign":
        return f"Log {predicted_class} event. No immediate block required."
    return "No action required. Traffic appears benign."


# -------------------------------------------------------------------------
# 3. INCIDENT REPORTS
# -------------------------------------------------------------------------
def generate_incident_report(
    timestamp: Optional[str] = None,
    source_ip: Optional[str] = None,
    destination_ip: Optional[str] = None,
    predicted_class: str = "Unknown",
    risk_level: str = "Low",
    confidence: float = 0.0,
    explanation: str = "",
    recommended_action_text: str = "",
) -> str:
    """
    Build a formatted security incident report as a string.

    Call save_report() to write it to disk.
    """
    ts = timestamp or datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    report = f"""
================================================================================
SENTINEL AI - SECURITY INCIDENT REPORT
================================================================================
Date/Time    : {ts}
Source IP    : {source_ip or 'N/A'}
Dest. IP     : {destination_ip or 'N/A'}
Predicted    : {predicted_class}
Risk Level   : {risk_level}
Confidence   : {confidence:.2%}
================================================================================
EXPLANATION
--------------------------------------------------------------------------------
{explanation or 'No explanation available.'}
--------------------------------------------------------------------------------
RECOMMENDED ACTION
--------------------------------------------------------------------------------
{recommended_action_text or 'No action specified.'}
================================================================================
END OF REPORT
================================================================================
"""
    return report.strip()


def save_report(report_text: str, filename: Optional[str] = None) -> Path:
    """
    Save an incident report string to the reports/ directory.
    Returns the path to the saved file.
    """
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    if filename is None:
        filename = f"incident_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
    path = REPORTS_DIR / filename
    path.write_text(report_text, encoding="utf-8")
    logger.info(f"Incident report saved to {path}")
    return path


# -------------------------------------------------------------------------
# 4. BATCH SCORING (connects model output to security layer)
# -------------------------------------------------------------------------
def score_batch(
    model: Any,
    X: pd.DataFrame,
    feature_names: List[str],
    target_mapping: Dict[str, int],
    source_ips: Optional[List[str]] = None,
    dest_ips: Optional[List[str]] = None,
) -> List[Dict[str, Any]]:
    """
    Score an entire batch of traffic flows.

    For each row:
      1. Predict class + confidence using the model
      2. Determine if malicious (predicted class != BENIGN)
      3. Assign risk level (Low / Medium / High)
      4. Generate plain-language explanation
      5. Build an incident report dictionary

    Returns a list of dictionaries, one per row.
    """
    predictions, probabilities = predict_with_confidence(model, X)

    benign_encoded = find_benign_encoded(target_mapping)

    results: List[Dict[str, Any]] = []

    for i in range(len(predictions)):
        pred = int(predictions[i])

        # Confidence = probability the model assigned to the predicted class
        prob_row = probabilities[i]
        confidence = (
            float(prob_row[pred]) if pred < len(prob_row) else float(np.max(prob_row))
        )

        # Is this malicious? If we know which class is BENIGN, anything else is an attack.
        if benign_encoded is not None:
            is_malicious = pred != benign_encoded
        else:
            # Fallback: if we can't identify BENIGN, treat every prediction as suspicious
            is_malicious = True

        risk_level, risk_score = classify_risk_level(confidence, is_malicious)
        class_name = get_predicted_class_name(pred, target_mapping)

        # Single-row slice for explanation
        sample_df = X.iloc[[i]]
        explanation = explain_prediction(model, sample_df, feature_names, top_n=5)
        action = recommended_action(risk_level, class_name)

        report = generate_incident_report(
            timestamp=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            source_ip=source_ips[i] if source_ips else None,
            destination_ip=dest_ips[i] if dest_ips else None,
            predicted_class=class_name,
            risk_level=risk_level,
            confidence=confidence,
            explanation=explanation,
            recommended_action_text=action,
        )

        results.append({
            "row_index": i,
            "predicted_class": class_name,
            "predicted_encoded": pred,
            "confidence": confidence,
            "risk_level": risk_level,
            "risk_score": risk_score,
            "is_malicious": is_malicious,
            "explanation": explanation,
            "recommended_action": action,
            "report": report,
        })

    malicious_count = sum(1 for r in results if r["is_malicious"])
    logger.info(f"Scored {len(results)} flows. {malicious_count} flagged as malicious.")
    return results


# -------------------------------------------------------------------------
# Standalone guard (does not run on import)
# -------------------------------------------------------------------------
if __name__ == "__main__":
    print("Run via Streamlit: streamlit run src/app.py")