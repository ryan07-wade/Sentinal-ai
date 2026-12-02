🛡️ SENTINEL AI

Explainable Network Intrusion Detection & Security Intelligence System

A beginner-friendly, batch-processing intrusion detection demo built with Python, Streamlit and Random Forest.

Show Image Show Image Show Image Show Image

Table of Contents
Overview
Features
Project Structure
Prerequisites
Installation
Usage
Risk Scoring
Model Metrics
Troubleshooting
Contributing
License
Overview

SENTINEL AI is an educational network-traffic analysis platform. It:

Loads a CSV file of network traffic (e.g. the public CIC-IDS2017 dataset).
Cleans the data, removes identifiers that would cause data leakage, and encodes categorical fields.
Trains a Random Forest classifier to separate benign from malicious traffic.
Evaluates the model with accuracy, precision, recall, F1-score and a confusion matrix.
Scores every row, assigns a risk level (Low / Medium / High) and explains why a flow was flagged.
Generates downloadable incident reports for flagged flows.

The UI is a Streamlit dashboard that runs locally.

Note: This is a batch-processing demo. No live packet capture is performed. A real-time IDS would need low-level tooling (Scapy, AF_PACKET, eBPF) and is out of scope for this project.

Features
Feature	Where to find it
Upload a CSV and predict	Upload & Predict page
Train a Random Forest model	Train Model on Uploaded Data button
Risk scoring (Low / Medium / High)	Prediction table and Alerts History
Explainable predictions (top-5 features)	Explanation column
Download predictions as CSV	Download Predictions CSV button
Incident reports (.txt)	Incident Reports page
Recent alerts, colour-coded by risk	Alerts History page
Accuracy, precision, recall, F1, feature importance	Model Info page
Project Structure
text
sentinel-ai/
├── data/
│   ├── raw/             # Put your CSV files here
│   └── processed/       # Auto-generated after cleaning
├── models/              # Trained model files (.pkl)
├── reports/             # Generated incident reports (.txt)
├── src/
│   ├── __init__.py
│   ├── utils.py
│   ├── data_engineering.py
│   ├── model.py
│   ├── security.py
│   └── app.py
├── run.py               # Entry point, launches Streamlit
├── requirements.txt
└── README.md
What each part does
Path	Purpose
data/raw/	Raw CSV files you provide. Don't edit files here, just drop in a new one.
data/processed/	Cleaned data, created automatically.
models/	Saved artefacts: random_forest.pkl, target_mapping.pkl, feature_names.pkl, label_encoder.pkl.
reports/	Incident reports (incident_*.txt).
src/utils.py	Logging helper, safe CSV reader, joblib wrappers.
src/data_engineering.py	Load CSV, clean, encode, split into train/test sets.
src/model.py	train_random_forest(), evaluate_model(), save_model(), load_model(), predict_with_confidence(), get_feature_importance().
src/security.py	Risk tiering, plain-English explanations, incident reports, batch scoring (score_batch).
src/app.py	Streamlit UI: pages, navigation, download buttons.
run.py	Runs streamlit run src/app.py.
How the pieces connect
text
run.py  →  src/app.py (Streamlit UI)
              ├── src/data_engineering.py   load & clean CSV
              ├── src/model.py              train / load Random Forest
              └── src/security.py           risk scoring, explanations, reports
Prerequisites
Requirement	Version
Python	3.8+ (tested with 3.10)
pip	Included with Python
Git	Optional, for cloning
Dataset	A traffic CSV such as CIC-IDS2017

Tip: Use a virtual environment to keep dependencies isolated.

Installation
1. Clone the repository
bash
git clone https://github.com/your-username/sentinel-ai.git
cd sentinel-ai
2. Create and activate a virtual environment

Windows (PowerShell):

powershell
python -m venv venv
.\venv\Scripts\activate

macOS / Linux:

bash
python -m venv venv
source venv/bin/activate

You should see (venv) at the start of your prompt.

3. Install dependencies
bash
pip install --upgrade pip
pip install -r requirements.txt

This installs pandas, numpy, scikit-learn, joblib, streamlit, plotly and the other requirements.

4. Add a dataset

Download a network-traffic CSV (for example, a CIC-IDS2017 file from the official page) and save it in data/raw/, e.g. as cybersecurity_attacks.csv.

Your CSV must include a Label column marking each flow as benign or malicious.

Usage
Start the app

From the project root:

bash
python run.py

Then open the local URL shown in the terminal (usually http://localhost:8501).

Train a model
Click Browse files and upload your CSV.
Wait for the green confirmation bar (e.g. "Loaded … 40000 rows × 25 columns").
Click Train Model on Uploaded Data.

Training will:

Clean the data (drop missing/infinite values and leakage columns)
Split into 80% train / 20% test (stratified when possible)
Train a Random Forest (100 trees, default hyperparameters)
Evaluate the model and show metrics on the Model Info page
Save the model and supporting files to models/
Run predictions
Click Analyze Traffic.
Every row is scored and given a Risk Level and an Explanation (top-5 important features).
Download the results with Download Predictions CSV.
Incident reports
The Incident Reports page lists every generated .txt report, with a download link for each.
Save This Report creates a fresh report for the most recent flow.
Alerts history

The Alerts History page shows the last 50 scored rows from the current session, with time, predicted class, confidence, risk level, risk score and recommended action. Risk levels are colour-coded (🔴 High, 🟠 Medium, 🟢 Low). Use Clear History to reset it.

Risk Scoring
Malicious probability	Risk level
≥ 0.75	High
0.50 – 0.74	Medium
< 0.50	Low (even if the model predicts "malicious")

A recommended action is shown for each level, in both the table and the incident report.

Model Metrics

The Model Info page shows:

Metric	Meaning
Accuracy	Overall share of correct predictions.
Precision	When the model says "malicious", how often it is right.
Recall	Of all real attacks, how many the model caught.
F1-Score	Harmonic mean of precision and recall; a good summary for imbalanced data.
Confusion Matrix	True/false positives and negatives in a table.
Feature Importance	Top-10 features driving the model's decisions (model.feature_importances_).

These are computed once at training time and are not recalculated on every prediction.

Troubleshooting
Problem	Likely cause and fix
Training failed: 'Label'	The target column is missing or named differently. Make sure your CSV has a column called Label.
requirements.txt not found	Run commands from the project root, the folder containing run.py.
streamlit not recognised	Activate your virtual environment, then reinstall with pip install -r requirements.txt.
Port 8501 already in use	Close the other Streamlit instance, or run streamlit run src/app.py --server.port 8502.
Contributing
Fork the repository.
Create a feature branch: git checkout -b my-feature
Make your changes (new visualisation, better error handling, UI improvements, etc.).
Run the app locally to verify: python run.py
Commit: git add . && git commit -m "Add new chart"
Push: git push origin my-feature
Open a Pull Request describing your changes.

Please keep code Pythonic, well-commented and free of syntax errors.

License

This project is licensed under the MIT License. See the LICENSE file for details.

Acknowledgements

Created by [VADLA BHANU PRAKASH CHARY]. Built as a learning project for beginner-level Python, data science and Streamlit, and to show how machine-learning models can be made explainable to security analysts.
