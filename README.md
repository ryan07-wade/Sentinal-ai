SENTINEL AI – Explainable Network Intrusion Detection & Security Intelligence System
A beginner‑friendly, batch‑processing intrusion detection demo built with Python, Streamlit and Random Forest.

Table of Contents
What is SENTINEL AI?
Project Architecture
Folder Structure
Features
Prerequisites
Setup & Installation
Running the Application
Training a Model
Running Predictions & Risk Scoring
Incident Reports & Downloads
Model Information & Metrics
Alerts History
Folder & File Overview
How to Contribute
License
Contact & Acknowledgements


1️⃣ What is SENTINEL AI?
SENTINEL AI is an educational network‑traffic analysis platform that:

Loads a CSV file containing network traffic (e.g., the public CIC‑IDS2017 dataset).
Cleans the data, removes identifiers that would cause data‑leakage, and encodes categorical fields.
Trains a Random Forest classifier to differentiate benign traffic from malicious traffic.
Evaluates the model with precision, recall, F1‑score and a confusion matrix.
Scores every row of the data, assigns a risk level (Low / Medium / High) and explains why a particular flow was flagged.
Generates downloadable security incident reports for each flagged flow.
The UI is a Streamlit dashboard that runs locally on your laptop – no live packet capture is performed.

Note: This is a batch‑processing demo. Real‑time IDS (e.g., live packet capture) would require kernel‑level libraries (Scapy, AF_PACKET, eBPF) and is out of scope for this beginner project.




2️⃣ Project Architecture
sentinel-ai/
│
├─ data/
│   ├─ raw/            # <-- put your CSV files here (e.g., CIC‑IDS2017)
│   └─ processed/      # created automatically after cleaning
│
├─ models/             # trained model files (RandomForest.pkl, etc.)
│
├─ reports/            # generated security incident reports (txt)
│
├─ src/
│   ├─ __init__.py
│   ├─ utils.py
│   ├─ data_engineering.py
│   ├─ model.py
│   ├─ security.py
│   └─ app.py
│
├─ run.py              # entry point that launches Streamlit
├─ requirements.txt    # Python dependencies
└─ README.md           # <-- you are reading it now
How the pieces talk to each other
run.py → launches src/app.py (Streamlit UI)
src/app.py
   ├─ UI & navigation (Dashboard, Upload & Predict, …)
   ├─ calls src.data_engineering.py → load & clean CSV
   ├─ calls src.model.py → train / load RandomForest model
   └─ calls src.security.py → risk scoring, explanations, report generation



3️⃣ Folder Structure (explained)
Folder	Purpose
data/raw/	Raw CSV files you upload (e.g., cybersecurity_attacks.csv). Never edit files inside this folder – just drop a new file here.
data/processed/	Auto‑generated after the CSV is cleaned. Never edit manually.
models/	Serialized objects created by joblib – the trained Random Forest, the LabelEncoder, and the feature‑name list.
reports/	Plain‑text files (incident_*.txt) that you can download from the UI.
src/	All Python source files (utils, data handling, model, security, UI).
run.py	Small script that runs streamlit run src/app.py.
requirements.txt	List of Python packages required to run the project.
README.md	This file – you are reading it!




4️⃣ Features
Feature	Where to find it
Upload & Predict	Dashboard → Upload & Predict page
Train a Random Forest model	Same page – green “Train Model on Uploaded Data” button
Risk scoring (Low / Medium / High)	Automatic – shown in the prediction table and alerts history
Explainable predictions	Click a row → Explanation column shows the top‑5 important features
Downloadable predictions CSV	“Download Predictions CSV” button on the Dashboard
Incident reports	Incident Reports page – downloadable .txt files
Alerts History	Alerts History page – recent 50 rows, colour‑coded by risk
Model Info	Model Info page – accuracy, precision, recall, F1, feature importance
Batch analysis only	No live packet capture – you upload a CSV file and the app processes it in the background


5️⃣ Prerequisites
Requirement	Minimum version
Python	3.8+ (tested with 3.10)
pip	comes with Python
Git (optional)	for cloning the repo
Internet	to download the CIC‑IDS2017 CSV (or any similar dataset)
Tip: Use a virtual environment so the packages stay isolated from your system Python.




6️⃣ Setup & Installation
6.1 Clone / download the repository

# Open PowerShell and navigate to a folder where you want the project
cd C:\Users\YourName\Documents   # or any folder you like

# Clone the repo (replace the URL with the actual GitHub URL)
git clone https://github.com/ryan07-wade/sentinel-ai.git
cd sentinel-ai
If you prefer to copy the files manually, just create the folder structure shown in the Folder Structure section and paste the source files (src/, run.py, requirements.txt, etc.).

6.2 Create a virtual environment

python -m venv venv          # creates a folder named "venv"
.\venv\Scripts\activate      # Windows PowerShell
# (macOS / Linux)  source venv/bin/activate
You should now see (venv) at the beginning of your prompt.

6.3 Install the required packages

pip install --upgrade pip
pip install -r requirements.txt
You should see a list of packages being installed (pandas, numpy, scikit-learn, joblib, streamlit, plotly, …).

If you get an error that the file does not exist, make sure requirements.txt is in the same folder as run.py (the project root).

6.4 Download a network‑traffic dataset
The easiest dataset to start with is CIC‑IDS2017 – Friday Working‑Hours.

Download the file from: https://github.com/defcom17/CIC-IDS2017/raw/master/Data/IDS2017_FridayWorkingHours.csv
Save it as cybersecurity_attacks.csv (or any name you like) inside data/raw/:

# Example (adjust the path if your download location is different)
Move-Item .\IDS2017_FridayWorkingHours.csv .\sentinel-ai\data\raw\cybersecurity_attacks.csv
If you prefer a different CSV, just make sure it contains the columns listed in the Data section of the README (Timestamp, Source IP, Destination IP, …, Payload) and includes a column called Label that indicates whether the flow is benign or malicious.





 Running the Application
From the project root (sentinel-ai/), execute:


python run.py
You will see something like:

🛡️  Starting SENTINEL AI dashboard...
You can now view your Streamlit app in your browser.

Local URL:  http://localhost:8501
Network URL: http://192.168.1.42:8501
Open the Local URL in your web browser. The dashboard will open and you will see the Dashboard page by default.



7️⃣ Training a Model
Upload your CSV file (e.g., cybersecurity_attacks.csv) using the Browse files button.
The top‑green bar will confirm the file was loaded (e.g., “Loaded … 40000 rows × 25 columns”).
Click the green button “Train Model on Uploaded Data”.
The app will:

clean the data (drop missing/infinite values, drop leakage columns)
split the data into 80 % training / 20 % test (stratified when possible)
train a Random Forest with default hyper‑parameters (100 trees)
evaluate the model and display the metrics in the Model Info tab
persist the model and supporting artefacts in the models/ folder
If training fails you will see an error banner (e.g., “Training failed: 'Label'”). The most common cause is a missing or mis‑named target column – see the “Why it failed” section below for details.



8️⃣ Running Predictions & Risk Scoring
After the model is trained:

Click “Analyze Traffic” on the same page.
The app will score every row of the uploaded CSV, add a Risk Level (Low / Medium / High) and an Explanation (top‑5 important features).
A table with the results appears; you can download it as Predictions CSV.
The risk thresholds are:

Probability	Risk Level
≥ 0.75	High
0.50 – 0.74	Medium
< 0.50	Low (even if the model says “malicious”)
The recommended action for each risk level is shown in the table and also in the incident report.



9️⃣ Incident Reports & Downloads
Dashboard → Incident Reports page lists every .txt file that has been generated.
You can download any report directly from that page.
The last prediction you made also has a “Save This Report” button that creates a fresh report containing the most recent flow’s details.


🔟 Model Information & Metrics
The Model Info page shows:

Metric	Meaning
Accuracy	Overall correct predictions (including true negatives).
Precision	When the model says “malicious”, how often is it right?
Recall	Of all real attacks, how many did the model catch?
F1‑Score	Harmonic mean of precision and recall – a good single‑number summary for imbalanced data.
Confusion Matrix	Visual table of true‑positive, false‑positive, true‑negative, false‑negative counts.
Feature Importance	Bar chart of the top‑10 features that contributed most to the model’s decisions (derived from model.feature_importances_).
These numbers are calculated once during training and are displayed for reference. They are not recomputed on every prediction.



1️⃣1️⃣ Alerts History
The Alerts History page shows the last 50 rows you have scored in the current session.

Each row shows: Time, Predicted Class, Confidence, Risk Level, Risk Score, and the recommended action.
The Risk Level column is colour‑coded (red = High, orange = Medium, green = Low) for quick visual scanning.
You can clear the history with the “Clear History” button.



1️⃣2️⃣ Folder & File Overview (quick reference)
Path	What you’ll find
src/utils.py	Logging helper, safe CSV reader, joblib wrappers
src/data_engineering.py	Load CSV → clean → encode → split → return X_train, y_train, …
src/model.py	train_random_forest(), evaluate_model(), save_model(), load_model(), predict_with_confidence(), get_feature_importance()
src/security.py	Risk tiering, plain‑English explanations, incident‑report generation, batch scoring (score_batch)
src/app.py	Streamlit UI – all pages, navigation, download buttons, etc.
run.py	One‑liner that launches streamlit run src/app.py
requirements.txt	List of pip packages
data/raw/	Place your CSV files here (e.g., cybersecurity_attacks.csv)
models/	Auto‑created – stores random_forest.pkl, target_mapping.pkl, feature_names.pkl, label_encoder.pkl
reports/	Auto‑created – stores incident_*.txt files

12️⃣ How to Contribute
Fork the repository on GitHub.
Create a feature branch (git checkout -b my‑feature).
Make your changes (e.g., add a new visualisation, improve error handling, extend the UI).
Run the app locally to verify everything works (python run.py).
Commit your changes (git add . && git commit -m "Add new chart").
Push to your fork (git push origin my‑feature).
Open a Pull Request on GitHub and describe what you changed.
All contributions should keep the code Pythonic, well‑commented, and free of syntax errors. Run the unit‑test script (if you add any) before opening the PR.

13️⃣ License
This project is licensed under the MIT License – see the LICENSE file for details.

14️⃣ Contact & Acknowledgements
Created by [VADLA BHANU PRKASH CHARY] – a senior Python developer, ML engineer, and cybersecurity enthusiast.

The project was built as a learning exercise for beginner‑level Python, data‑science, and Streamlit development, and as a demonstration of how to make machine‑learning models explainable to security analysts.

Feel free to open an issue on GitHub if you encounter any problem or have suggestions for improvement.


