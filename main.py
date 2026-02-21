from fastapi import FastAPI
from pydantic import BaseModel
from fastapi.middleware.cors import CORSMiddleware
from datetime import datetime
import joblib
import pandas as pd   # ✅ Added
from features import extract_features

# ----------------------------
# FastAPI Setup
# ----------------------------
app = FastAPI(title="Phishing URL Checker API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # For development only
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ----------------------------
# Request Model
# ----------------------------
class URLRequest(BaseModel):
    url: str

# ----------------------------
# Load ML Model
# ----------------------------
model = joblib.load("model.pkl")

# ----------------------------
# Storage
# ----------------------------
reported_sites = {}
blacklisted_sites = set()

# ----------------------------
# Analyze Endpoint
# ----------------------------
@app.post("/analyze")
def analyze_url(request: URLRequest):
    url = request.url

    # 1️⃣ Check Blacklist First
    if url in blacklisted_sites:
        return {
            "url": url,
            "status": "Blacklisted Website 🚫",
            "risk_score": 100,
            "explanation": "This website has been reported multiple times and is blacklisted."
        }

    # 2️⃣ Feature Extraction
    features = extract_features(url)

    # ✅ Convert to DataFrame with feature names
    feature_df = pd.DataFrame([features], columns=model.feature_names_in_)

    # 3️⃣ Prediction
    prediction = model.predict(feature_df)[0]

    try:
        probability = model.predict_proba(feature_df)[0][1]
        risk_score = round(probability * 100, 2)
    except:
        risk_score = None

    # 4️⃣ Result Decision
    if prediction == 1:
        status = "Phishing Website ⚠️"
        explanation = "Multiple suspicious security indicators detected."
    else:
        status = "Legitimate Website ✅"
        explanation = "Security indicators appear safe."

    return {
        "url": url,
        "status": status,
        "risk_score": risk_score,
        "explanation": explanation
    }

# ----------------------------
# Report Endpoint
# ----------------------------
@app.post("/report")
def report_url(request: URLRequest):
    url = request.url

    # Feature Extraction
    features = extract_features(url)

    # ✅ Convert to DataFrame
    feature_df = pd.DataFrame([features], columns=model.feature_names_in_)

    try:
        probability = model.predict_proba(feature_df)[0][1]
        risk_score = round(probability * 100, 2)
    except:
        risk_score = None

    # Store Report
    if url in reported_sites:
        reported_sites[url]["count"] += 1
    else:
        reported_sites[url] = {
            "first_reported": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "count": 1,
            "risk_score": risk_score
        }

    # Auto Blacklist After 3 Reports
    if reported_sites[url]["count"] >= 3:
        blacklisted_sites.add(url)

    return {
        "message": "Website reported successfully ✅",
        "url": url,
        "total_reports_for_this_url": reported_sites[url]["count"],
        "blacklisted": url in blacklisted_sites
    }

# ----------------------------
# Dashboard API
# ----------------------------
@app.get("/reports")
def get_reports():
    return {
        "total_unique_reported_sites": len(reported_sites),
        "reported_sites": reported_sites,
        "blacklisted_sites": list(blacklisted_sites)
    }

# ----------------------------
# Root
# ----------------------------
@app.get("/")
def root():
    return {"message": "Phishing URL Checker API is running."}