"""
app.py - SENTINEL AI Streamlit Dashboard.

Cybersecurity-themed interface for:
- Uploading network traffic CSVs
- Training / loading a Random Forest IDS model
- Predicting and classifying risk (Low / Medium / High)
- Explaining predictions with feature importance
- Generating and downloading incident reports
"""

import sys
from datetime import datetime  
from pathlib import Path
from typing import List, Optional


import numpy as np
import pandas as pd
import plotly.express as px
import streamlit as st

# -------------------------------------------------------------------------
# Ensure imports work whether launched via `streamlit run src/app.py`
# or `python run.py` from the project root.
# -------------------------------------------------------------------------
ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from src.utils import setup_logging, safe_read_csv, save_artifact, load_artifact
from src.data_engineering import prepare_dataset, LEAKAGE_COLUMNS
from src.model import (
    train_random_forest,
    evaluate_model,
    save_model,
    load_model,
    predict_with_confidence,
    get_feature_importance,
)
from src.security import (
    score_batch,
    generate_incident_report,
    save_report,
    classify_risk_level,
    get_predicted_class_name,
    find_benign_encoded,
    recommended_action,
)

logger = setup_logging()

MODEL_PATH = Path("models/random_forest.pkl")
MAPPING_PATH = Path("models/target_mapping.pkl")
FEATURES_PATH = Path("models/feature_names.pkl")
ENCODER_PATH = Path("models/label_encoder.pkl")
DATA_DIR = Path("data/raw")
REPORTS_DIR = Path("reports")

# -------------------------------------------------------------------------
# Page config + cybersecurity theme CSS
# -------------------------------------------------------------------------
st.set_page_config(
    page_title="SENTINEL AI | Network Intrusion Detection",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown(
    """
    <style>
    .stApp { background-color: #050505; color: #e0e0e0; }
    .block-container { padding-top: 2rem; }
    .cyber-card {
        background: #0a0a0a;
        border: 1px solid #00ff41;
        border-radius: 8px;
        padding: 1rem;
        margin-bottom: 1rem;
        box-shadow: 0 0 10px rgba(0,255,65,0.08);
    }
    .metric-big { font-size: 2rem; font-weight: bold; color: #00ff41; }
    .metric-label { color: #888; font-size: 0.85rem; }
    .risk-high   { color: #ff003d; font-weight: bold; }
    .risk-medium { color: #ffaa00; font-weight: bold; }
    .risk-low    { color: #00ff41; font-weight: bold; }
    .stButton>button {
        background-color: #00ff41;
        color: #000;
        border: none;
        border-radius: 4px;
        font-weight: bold;
    }
    .stButton>button:hover { background-color: #00cc33; }
    </style>
    """,
    unsafe_allow_html=True,
)

# -------------------------------------------------------------------------
# Session state initialization
# -------------------------------------------------------------------------
def init_session_state():
    defaults = {
        "model": None,
        "target_mapping": None,
        "feature_names": None,
        "label_encoder": None,
        "metrics": None,
        "history": [],
        "df_raw": None,
        "predictions_df": None,
        "reports": [],
    }
    for key, value in defaults.items():
        if key not in st.session_state:
            st.session_state[key] = value

init_session_state()

# -------------------------------------------------------------------------
# Artifact helpers
# -------------------------------------------------------------------------
def load_saved_artifacts():
    """Load model + metadata if they exist on disk."""
    if MODEL_PATH.exists():
        try:
            st.session_state.model = load_model(str(MODEL_PATH))
        except Exception as e:
            st.error(f"Could not load model: {e}")

    if MAPPING_PATH.exists():
        try:
            st.session_state.target_mapping = load_artifact(str(MAPPING_PATH))
        except Exception:
            pass

    if FEATURES_PATH.exists():
        try:
            st.session_state.feature_names = load_artifact(str(FEATURES_PATH))
        except Exception:
            pass

    if ENCODER_PATH.exists():
        try:
            st.session_state.label_encoder = load_artifact(str(ENCODER_PATH))
        except Exception:
            pass

load_saved_artifacts()

# -------------------------------------------------------------------------
# Sidebar navigation
# -------------------------------------------------------------------------
st.sidebar.title("🛡️ SENTINEL AI")
st.sidebar.caption("Network Intrusion Detection & Security Intelligence")
page = st.sidebar.radio(
    "Navigate",
    [
        "Dashboard",
        "Upload & Predict",
        "Alerts History",
        "Model Info",
        "Incident Reports",
    ],
)

st.sidebar.divider()
st.sidebar.write("**Model Status:**")
if st.session_state.model is not None:
    st.sidebar.success("Trained model loaded")
else:
    st.sidebar.warning("No model trained yet")

st.sidebar.divider()
st.sidebar.caption("Batch analysis only. No live packet capture.")

# -------------------------------------------------------------------------
# Page: Dashboard
# -------------------------------------------------------------------------
def render_dashboard():
    st.title("📊 Security Dashboard")
    st.markdown("Overview of network traffic analyzed by SENTINEL AI.")

    if st.session_state.predictions_df is None:
        st.info("No predictions yet. Go to **Upload & Predict** to analyze traffic.")
        return

    df = st.session_state.predictions_df

    # Top metrics
    c1, c2, c3, c4, c5 = st.columns(5)
    total = len(df)
    malicious = int((df["Predicted Class"] != "BENIGN").sum()) if "BENIGN" in df["Predicted Class"].values else len(df)
    benign = total - malicious
    high_risk = int((df["Risk Level"] == "High").sum())
    medium_risk = int((df["Risk Level"] == "Medium").sum())

    with c1:
        st.markdown('<div class="cyber-card">', unsafe_allow_html=True)
        st.markdown('<div class="metric-big">{}</div>'.format(total), unsafe_allow_html=True)
        st.markdown('<div class="metric-label">Total Flows Analyzed</div>', unsafe_allow_html=True)
        st.markdown('</div>', unsafe_allow_html=True)

    with c2:
        st.markdown('<div class="cyber-card">', unsafe_allow_html=True)
        st.markdown('<div class="metric-big">{}</div>'.format(malicious), unsafe_allow_html=True)
        st.markdown('<div class="metric-label">Malicious Detected</div>', unsafe_allow_html=True)
        st.markdown('</div>', unsafe_allow_html=True)

    with c3:
        st.markdown('<div class="cyber-card">', unsafe_allow_html=True)
        st.markdown('<div class="metric-big">{}</div>'.format(benign), unsafe_allow_html=True)
        st.markdown('<div class="metric-label">Benign Flows</div>', unsafe_allow_html=True)
        st.markdown('</div>', unsafe_allow_html=True)

    with c4:
        st.markdown('<div class="cyber-card">', unsafe_allow_html=True)
        st.markdown('<div class="metric-big risk-high">{}</div>'.format(high_risk), unsafe_allow_html=True)
        st.markdown('<div class="metric-label">High Risk Alerts</div>', unsafe_allow_html=True)
        st.markdown('</div>', unsafe_allow_html=True)

    with c5:
        st.markdown('<div class="cyber-card">', unsafe_allow_html=True)
        st.markdown('<div class="metric-big risk-medium">{}</div>'.format(medium_risk), unsafe_allow_html=True)
        st.markdown('<div class="metric-label">Medium Risk Alerts</div>', unsafe_allow_html=True)
        st.markdown('</div>', unsafe_allow_html=True)

    st.divider()

    col_chart1, col_chart2 = st.columns(2)

    with col_chart1:
        st.subheader("Attack Type Distribution")
        class_counts = df["Predicted Class"].value_counts().reset_index()
        class_counts.columns = ["Predicted Class", "Count"]
        fig = px.pie(
            class_counts,
            names="Predicted Class",
            values="Count",
            title="Predicted Traffic Classes",
            color_discrete_sequence=px.colors.sequential.Greens,
        )
        fig.update_traces(textposition="inside", textinfo="percent+label")
        st.plotly_chart(fig, use_container_width=True)

    with col_chart2:
        st.subheader("Risk Level Distribution")
        risk_counts = df["Risk Level"].value_counts().reset_index()
        risk_counts.columns = ["Risk Level", "Count"]
        color_map = {"High": "#ff003d", "Medium": "#ffaa00", "Low": "#00ff41"}
        fig = px.bar(
            risk_counts,
            x="Risk Level",
            y="Count",
            color="Risk Level",
            color_discrete_map=color_map,
            title="Alerts by Risk Tier",
        )
        st.plotly_chart(fig, use_container_width=True)

    st.subheader("Prediction Results (Sample)")
    st.dataframe(df.head(20), use_container_width=True)

    # Download predictions CSV
    csv = df.to_csv(index=False).encode("utf-8")
    st.download_button(
        label="⬇️ Download Predictions CSV",
        data=csv,
        file_name="sentinel_predictions.csv",
        mime="text/csv",
    )

# -------------------------------------------------------------------------
# Page: Upload & Predict
# -------------------------------------------------------------------------
def render_upload_predict():
    st.title("📁 Upload & Predict")
    st.markdown(
        "Upload a network traffic CSV (e.g., CIC-IDS2017). "
        "If no trained model exists, SENTINEL AI will train one on your data."
    )

    uploaded_file = st.file_uploader("Choose a CSV file", type=["csv"])

    if uploaded_file is not None:
        # Save uploaded file to data/raw
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        saved_path = DATA_DIR / uploaded_file.name
        saved_path.write_bytes(uploaded_file.getbuffer())

        try:
            df_raw = safe_read_csv(saved_path)
            st.session_state.df_raw = df_raw
            st.success(f"Loaded {uploaded_file.name} — {len(df_raw)} rows × {len(df_raw.columns)} columns")
            st.dataframe(df_raw.head(), use_container_width=True)
        except Exception as e:
            st.error(f"Failed to read CSV: {e}")
            return

    # Train / Load model section
    st.divider()
    st.subheader("Model")

    if st.session_state.model is None:
        st.warning("No trained model found. Train a new Random Forest model below.")
        if st.button("🚀 Train Model on Uploaded Data"):
            if st.session_state.df_raw is None:
                st.error("Please upload a CSV first.")
            else:
                with st.spinner("Cleaning data and training Random Forest..."):
                    try:
                        (
                            X_train,
                            X_test,
                            y_train,
                            y_test,
                            le,
                            mapping,
                            feature_names,
                        ) = prepare_dataset(str(saved_path))

                        st.session_state.label_encoder = le
                        st.session_state.target_mapping = mapping
                        st.session_state.feature_names = feature_names
                        st.session_state.X_train = X_train
                        st.session_state.y_train = y_train
                        st.session_state.X_test = X_test
                        st.session_state.y_test = y_test

                        model = train_random_forest(X_train, y_train)
                        st.session_state.model = model

                        metrics = evaluate_model(
                            model, X_test, y_test, target_names=list(mapping.keys())
                        )
                        st.session_state.metrics = metrics

                        # Persist artifacts
                        save_model(model, str(MODEL_PATH))
                        save_artifact(mapping, str(MAPPING_PATH))
                        save_artifact(feature_names, str(FEATURES_PATH))
                        save_artifact(le, str(ENCODER_PATH))

                        st.success("Model trained, evaluated, and saved to `models/`.")
                        st.experimental_rerun()
                    except Exception as e:
                        st.error(f"Training failed: {e}")
                        logger.exception("Training pipeline error")
    else:
        st.success("Trained model is active.")

    # Run predictions
    st.divider()
    st.subheader("Run Predictions")

    if st.session_state.model is None:
        st.info("Train or load a model before running predictions.")
        return

    if st.session_state.df_raw is None:
        st.info("Upload a CSV to score traffic.")
        return

    if st.button("🔍 Analyze Traffic"):
        with st.spinner("Scoring traffic flows..."):
            try:
                feature_names: List[str] = st.session_state.feature_names
                mapping: dict = st.session_state.target_mapping

                # Clean uploaded data for inference
                df = st.session_state.df_raw.copy()
                df.replace([np.inf, -np.inf], np.nan, inplace=True)
                df.dropna(inplace=True)

                drop_cols = [c for c in LEAKAGE_COLUMNS if c in df.columns]
                df.drop(columns=drop_cols, inplace=True)

                missing = [c for c in feature_names if c not in df.columns]
                if missing:
                    st.error(f"Uploaded data is missing required features: {missing}")
                    return

                X = df[feature_names]

                results = score_batch(
                    model=st.session_state.model,
                    X=X,
                    feature_names=feature_names,
                    target_mapping=mapping,
                )

                rows = []
                for r in results:
                    rows.append(
                        {
                            "Flow #": r["row_index"],
                            "Predicted Class": r["predicted_class"],
                            "Confidence": f"{r['confidence']:.2%}",
                            "Risk Level": r["risk_level"],
                            "Risk Score": r["risk_score"],
                            "Action": r["recommended_action"],
                        }
                    )

                pred_df = pd.DataFrame(rows)
                st.session_state.predictions_df = pred_df
                st.session_state.history.extend(results)

                st.success(f"Scored {len(results)} flows.")
                st.experimental_rerun()
            except Exception as e:
                st.error(f"Prediction failed: {e}")
                logger.exception("Prediction pipeline error")

# -------------------------------------------------------------------------
# Page: Alerts History
# -------------------------------------------------------------------------
def render_alerts_history():
    st.title("🚨 Security Alert History")
    st.markdown("Previously scored traffic flows and their risk classifications.")

    if not st.session_state.history:
        st.info("No alert history in this session.")
        return

    # Flatten last N alerts for display
    history = st.session_state.history[-50:]  # show recent 50
    rows = []
    for r in history:
        rows.append(
            {
                "Time": datetime.now().strftime("%H:%M:%S"),
                "Predicted Class": r["predicted_class"],
                "Confidence": f"{r['confidence']:.2%}",
                "Risk Level": r["risk_level"],
                "Risk Score": r["risk_score"],
                "Action": r["recommended_action"],
            }
        )
    hist_df = pd.DataFrame(rows)

    # Color coding helper
    def risk_color(val):
        if val == "High":
            return "color: #ff003d; font-weight: bold"
        if val == "Medium":
            return "color: #ffaa00; font-weight: bold"
        return "color: #00ff41; font-weight: bold"

    styled = hist_df.style.applymap(risk_color, subset=["Risk Level"])
    st.dataframe(styled, use_container_width=True)

    if st.button("🗑️ Clear History"):
        st.session_state.history = []
        st.experimental_rerun()

# -------------------------------------------------------------------------
# Page: Model Info
# -------------------------------------------------------------------------
def render_model_info():
    st.title("🧠 Model Information")
    st.markdown("Details about the trained Random Forest classifier.")

    if st.session_state.model is None:
        st.info("No model available yet.")
        return

    model = st.session_state.model
    feature_names: List[str] = st.session_state.feature_names or []
    mapping = st.session_state.target_mapping or {}

    col1, col2 = st.columns(2)
    with col1:
        st.markdown('<div class="cyber-card">', unsafe_allow_html=True)
        st.metric("Algorithm", "Random Forest Classifier")
        st.metric("Trees (n_estimators)", getattr(model, "n_estimators", "N/A"))
        st.metric("Classes", len(mapping) if mapping else 0)
        st.markdown('</div>', unsafe_allow_html=True)

    with col2:
        st.markdown('<div class="cyber-card">', unsafe_allow_html=True)
        if st.session_state.metrics:
            m = st.session_state.metrics["metrics"]
            st.metric("Accuracy", f"{m['accuracy']:.4f}")
            st.metric("Precision", f"{m['precision']:.4f}")
            st.metric("Recall", f"{m['recall']:.4f}")
            st.metric("F1-Score", f"{m['f1_score']:.4f}")
        else:
            st.write("No evaluation metrics stored.")
        st.markdown('</div>', unsafe_allow_html=True)

    st.divider()
    st.subheader("Top Feature Importance")
    if feature_names:
        try:
            imp_df = get_feature_importance(model, feature_names, top_n=10)
            fig = px.bar(
                imp_df,
                x="importance",
                y="feature",
                orientation="h",
                title="Features That Most Influence Predictions",
                color_discrete_sequence=["#00ff41"],
            )
            fig.update_layout(yaxis={"categoryorder": "total ascending"})
            st.plotly_chart(fig, use_container_width=True)

            st.caption(
                "Higher importance means the feature helped the Random Forest "
                "separate attacks from benign traffic more often across its trees."
            )
        except Exception as e:
            st.error(f"Could not compute feature importance: {e}")
    else:
        st.info("Feature names not available.")

    st.subheader("Class Label Mapping")
    if mapping:
        mapping_df = pd.DataFrame(list(mapping.items()), columns=["Label", "Encoded Value"])
        st.dataframe(mapping_df, use_container_width=True)
    else:
        st.info("Label mapping not available.")

# -------------------------------------------------------------------------
# Page: Incident Reports
# -------------------------------------------------------------------------
def render_reports():
    st.title("📄 Incident Reports")
    st.markdown("Downloadable security incident reports generated by SENTINEL AI.")

    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    files = sorted(REPORTS_DIR.glob("*.txt"), reverse=True)

    if not files:
        st.info("No incident reports have been generated yet.")
        return

    for f in files:
        col1, col2 = st.columns([5, 1])
        col1.write(f"`{f.name}`")
        col2.download_button(
            label="Download",
            data=f.read_text(encoding="utf-8"),
            file_name=f.name,
            mime="text/plain",
            key=f"dl_{f.name}",
        )

    st.divider()
    st.subheader("Generate Report from Last Prediction")
    if st.session_state.predictions_df is not None and st.session_state.history:
        last = st.session_state.history[-1]
        report_text = generate_incident_report(
            timestamp=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            source_ip="N/A (CSV upload)",
            destination_ip="N/A (CSV upload)",
            predicted_class=last["predicted_class"],
            risk_level=last["risk_level"],
            confidence=last["confidence"],
            explanation=last["explanation"],
            recommended_action_text=last["recommended_action"],
        )
        st.text_area("Report Preview", report_text, height=300)
        st.download_button(
            label="⬇️ Save This Report",
            data=report_text,
            file_name=f"incident_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt",
            mime="text/plain",
        )

# -------------------------------------------------------------------------
# Router
# -------------------------------------------------------------------------
if page == "Dashboard":
    render_dashboard()
elif page == "Upload & Predict":
    render_upload_predict()
elif page == "Alerts History":
    render_alerts_history()
elif page == "Model Info":
    render_model_info()
elif page == "Incident Reports":
    render_reports()

# Footer
st.divider()
st.caption(
    "SENTINEL AI — Educational batch network intrusion detection system. "
    "Does not perform live packet capture. Built with Python, Scikit-learn, and Streamlit."
)