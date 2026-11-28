# AI-NetSec Auditor

AI-NetSec Auditor is an interactive, hybrid network security auditing system built with Streamlit. It combines:

- Authorised, rate-limited Nmap service discovery
- JSON-configured rule-based security checks
- Random Forest and XGBoost risk classification
- Isolation Forest anomaly detection
- Hybrid rule/ML risk prioritisation
- PDF and CSV audit reports

The application is designed for controlled lab and thesis environments. It blocks public targets and only permits loopback or RFC 1918 private networks within `/24` or smaller scopes.

## Features

- **Authorisation gate:** Requires operator identity and explicit written-authorisation confirmation
- **Scope validation:** Allows only private or loopback IPv4 ranges; rejects subnets broader than `/24`
- **Safe service scanning:** Uses Nmap TCP connect and version scanning with `-T3` and a maximum packet rate
- **Rule audit:** Checks exposed services and outdated/vulnerable banners against `data/rules/security_rules.json`
- **Traffic analysis:** Extracts bidirectional flow features from `.pcap` and `.pcapng` files with Scapy
- **ML models:** Compares Random Forest and XGBoost classifiers and detects anomalies with Isolation Forest
- **Hybrid scoring:** Combines rule score, ML risk score, and anomaly rate
- **Reporting:** Generates downloadable PDF reports and prioritised findings CSV files
- **Audit trail:** Records authorised scan requests in `logs/audit_trail.jsonl`

## Technology Stack

- Python
- Streamlit
- pandas and NumPy
- scikit-learn
- XGBoost
- Scapy
- python-nmap
- Plotly
- Matplotlib
- FPDF

## Safety and Legal Notice

Use this project only on systems and networks you own or have explicit written permission to assess.

The application:

- Rejects public IP ranges
- Restricts targets to loopback or RFC 1918 private networks
- Rejects subnets broader than `/24`
- Uses a TCP connect scan rather than raw SYN scanning
- Limits Nmap timing to `-T3`
- Blocks intrusive, exploit, brute-force, DoS, and vulnerability-script keywords
- Requires a valid session authorisation token before starting a network scan

This software is an assessment aid and does not replace a professional penetration test or security audit.

## Prerequisites

- Python 3.10 or later
- Nmap installed and available on `PATH`
- For Scapy packet capture support on Windows, install Npcap
- A virtual environment is recommended

Verify Nmap with:

```powershell
nmap --version
```

## Installation

From the project root:

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

If PowerShell blocks virtual-environment activation, run:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\venv\Scripts\Activate.ps1
```

## Run the Application

```powershell
streamlit run app/main.py
```

Open the local URL shown by Streamlit, normally `http://localhost:8501`.

## Application Workflow

1. **Scope & Authorisation**
   Enter an operator name, target IP/CIDR, audit purpose, and written-authorisation confirmation.

2. **Authorised Network Discovery & Rule Audit**
   Run a safe Nmap TCP connect and service-version scan against the locked scope.

3. **Traffic Analysis & ML Anomaly Detection**
   Upload a lab `.pcap` or `.pcapng` file and choose Random Forest or XGBoost for risk classification.

4. **Hybrid Risk Assessment**
   Review composite findings and the prioritised remediation queue.

5. **Audit Reports**
   Generate and download a PDF report or export findings as CSV.

6. **Model Evaluation**
   Inspect macro precision, recall, F1, ROC-AUC, confusion matrices, feature importance, and Isolation Forest metrics.

## Model Training

Pretrained artifacts are stored in `models/`. To regenerate them:

```powershell
python -m ml.train_models
```

The trainer will use the UNSW-NB15 files if both of these exist:

```text
data/raw/UNSW_NB15_training-set.csv
data/raw/UNSW_NB15_testing-set.csv
```

If the files are unavailable or `--synthetic` is supplied, the trainer generates a synthetic dataset for pipeline testing:

```powershell
python -m ml.train_models --synthetic
```

Training creates:

- `models/rf_model.joblib`
- `models/xgb_model.joblib`
- `models/iso_forest.joblib`
- `models/scaler.joblib`
- `models/eval_metrics.json`

## Data and Output Paths

```text
data/raw/       UNSW-NB15 training and testing datasets
data/rules/     JSON security-rule definitions
models/         Trained models and evaluation metrics
logs/           JSONL authorisation audit trail
reports/        Generated PDF audit reports
data/processed/ Optional processed data
data/samples/   Optional packet or input samples
```

## Hybrid Risk Scoring

When both network and traffic findings are available, the composite score is calculated as:

```text
50% rule-based score
30% ML risk score
20% anomaly rate
```

Priority bands:

| Composite Score | Priority |
|---:|---|
| 80-100 | Critical |
| 60-79 | High |
| 35-59 | Medium |
| 0-34 | Low |

If no traffic is available, the composite score falls back to the rule score.

## Machine Learning Schema

The preprocessing pipeline aligns PCAP-derived and UNSW-NB15 features to 14 model columns:

- Duration: `dur`
- Packet counts: `spkts`, `dpkts`
- Byte counts: `sbytes`, `dbytes`
- Rate and load: `rate`, `sload`, `dload`
- Mean transfer sizes: `smean`, `dmean`
- Protocol indicators: `proto_tcp`, `proto_udp`, `proto_icmp`, `proto_other`

UNSW-NB15 attack categories are mapped to Low, Medium, High, and Critical operational risk classes.

## How the Models Work

The project uses three separate model components. Each model serves a different purpose and none is used as a replacement for the others.

### 1. Traffic-to-feature pipeline

For uploaded `.pcap` or `.pcapng` files, Scapy reads packets and the traffic extractor:

1. Filters packets containing an IP layer.
2. Identifies TCP, UDP, ICMP, or another protocol.
3. Creates a bidirectional 5-tuple-style flow by grouping packets between the same endpoints.
4. Calculates flow duration, source/destination packet counts, bytes, rate, load, and mean packet size.
5. Produces one feature row per grouped flow.

The flow features are then passed through `encode_features()`, which:

- Converts numeric fields to numbers and replaces invalid or infinite values with zero.
- Aligns all fields to the exact 14-column model schema.
- Encodes TCP, UDP, ICMP, and other protocols as binary one-hot columns.
- Applies the saved `StandardScaler` so inference uses the same scaling used during training.

This preprocessing step is the same for UNSW-NB15 training, testing, and uploaded PCAP inference.

### 2. Risk label mapping

The UNSW-NB15 `attack_cat` field is converted into four operational risk classes:

| UNSW-NB15 category | Risk class | Label |
|---|---:|---|
| Normal | 0 | Low |
| Reconnaissance, Analysis, Fuzzers | 1 | Medium |
| DoS, Generic, Worms | 2 | High |
| Exploits, Backdoor, Shellcode | 3 | Critical |

Categories not recognised by the mapping default to Medium. These labels make the model output suitable for the application's four-level prioritisation interface.

### 3. Random Forest risk classifier

`rf_model.joblib` is the baseline supervised classifier.

- It contains 150 decision trees.
- Each tree learns patterns from subsets of flows and model features.
- The maximum tree depth is 20.
- `class_weight="balanced"` gives minority risk classes more influence during training.
- A flow is assigned the class receiving the most support across the forest.
- `predict_proba()` also returns a probability for each risk class.

The application converts those probabilities into an interpretable 0-100 ML risk score:

```text
ML score = P(Low) * 10 + P(Medium) * 40
         + P(High) * 75 + P(Critical) * 100
```

For example, probabilities of `Low=10%`, `Medium=20%`, `High=30%`, and `Critical=40%` produce:

```text
(0.10 * 10) + (0.20 * 40) + (0.30 * 75) + (0.40 * 100) = 65.5
```

Random Forest is therefore both a category classifier and a source of probabilistic risk weighting.

### 4. XGBoost risk classifier

`xgb_model.joblib` is the extended supervised classifier.

- It uses 150 boosted decision trees.
- It uses `multi:softprob` because the result has four classes.
- It uses a maximum depth of 8 and a learning rate of 0.1.
- Balanced sample weights compensate for uneven class frequencies.
- Each new tree learns to correct the errors made by the preceding trees.

Like Random Forest, XGBoost returns class probabilities, which are converted to the same four-class labels and expected 0-100 ML risk score. The UI lets the operator choose between the two models for PCAP inference.

### 5. Isolation Forest anomaly detector

`iso_forest.joblib` is an unsupervised anomaly detector trained differently from the supervised classifiers.

It is trained only on rows whose training risk class is Low/Normal. The model:

1. Builds 150 random isolation trees.
2. Randomly partitions normal-flow feature space.
3. Learns that typical normal flows tend to require fewer unusual splits.
4. Gives flows that are isolated quickly or fall outside learned normal regions an anomaly score.

During inference:

- `predict()` returns `-1` for an anomaly and `1` for normal traffic.
- `decision_function()` provides a more normal/less normal raw score.
- The application reverses that score so a larger value means more anomalous.
- Raw anomaly scores are min-max normalised to a range from 0 to 1.
- `is_anomaly` is set to `1` for anomalous flows and `0` for normal flows.

Isolation Forest is not a replacement for risk classification: it answers whether a flow looks unusual, while Random Forest or XGBoost answers the likely supervised risk category.

### 6. Model training process

Running `python -m ml.train_models` performs the following sequence:

1. Loads UNSW-NB15 training and testing CSV files.
2. Falls back to 4,000 synthetic training and 1,000 synthetic testing records if the real files are absent or `--synthetic` is specified.
3. Encodes and aligns the 14 feature columns.
4. Fits and saves a `StandardScaler`.
5. Transforms the training and test data.
6. Maps UNSW-NB15 categories to the four risk classes.
7. Trains Random Forest and XGBoost on the same processed training data.
8. Trains Isolation Forest using only Low/Normal training rows.
9. Evaluates both supervised models on the test set.
10. Saves the three model artifacts and evaluation metrics.

In evaluation, the project uses macro precision, macro recall, macro F1, weighted F1, multiclass ROC-AUC, confusion matrices, training time, feature importance, and approximate inference latency.

Isolation Forest evaluation uses a binary ground truth: Low/Normal is `0`, and every other risk class is `1`. It reports Detection Rate/TPR, False Positive Rate, PR-AUC, and a binary confusion matrix.

### 7. End-to-end PCAP inference

During Page 3 of the Streamlit application:

1. The user uploads one packet capture.
2. Scapy groups packets into bidirectional flows.
3. `encode_features()` creates the model-compatible 14-column schema.
4. The saved scaler transforms the flows.
5. Isolation Forest adds `is_anomaly` and normalised `anomaly_score`.
6. The selected Random Forest or XGBoost model adds:
   - `predicted_risk_class`
   - `predicted_risk_label`
   - `ml_risk_score`
7. The results are stored in Streamlit session state for hybrid scoring and reporting.

### 8. How model output enters hybrid scoring

The Risk Dashboard aggregates traffic-level predictions for the source IP:

- Average `ml_risk_score` across flows
- Anomaly rate: percentage of flows flagged as anomalies

Each rule-based finding for that IP is then combined with these host-level ML values. The final score is:

```text
50% rule score + 30% ML risk score + 20% (anomaly rate * 100)
```

The rule score provides deterministic evidence from open ports and vulnerable banners. The ML score adds learned traffic risk, while the anomaly rate adds unsupervised deviation evidence.

## Testing

Run the test suite, if tests have been added:

```powershell
python -m pytest
```

The existing `tests/` directory may be expanded with tests for scope validation, scanning safeguards, feature extraction, model inference, scoring, and report generation.

## Project Structure

```text
app/
  main.py
  pages/
    1_scope_auth.py
    2_network_audit.py
    3_traffic_analysis.py
    4_risk_dashboard.py
    5_audit_reports.py
    6_model_evaluation.py
core/
  config.py
  report_generator.py
  risk_scorer.py
  rule_auditor.py
  scanner.py
  scope_guard.py
  traffic_extractor.py
ml/
  anomaly_detector.py
  evaluator.py
  preprocessing.py
  risk_classifier.py
  train_models.py
data/
models/
reports/
logs/
tests/
requirements.txt
```
