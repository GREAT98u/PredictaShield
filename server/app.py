from flask import Flask, request, jsonify
from flask_cors import CORS
import joblib
import os
import pandas as pd
from datetime import datetime
import csv
import random

app = Flask(__name__)
CORS(app)  # Enable CORS

# Load model pipeline (includes preprocessor + RandomForestClassifier)
model_path = os.path.join(os.path.dirname(__file__), "model.pkl")
model = joblib.load(model_path)

@app.route("/", methods=["GET"])
def home():
    return jsonify({"message": "🚀 Risk Scoring API (Flask) is live with RandomForestClassifier!"})

@app.route("/threat", methods=["GET"])
def get_threat_info():
    try:
        # Path to prediction_log.csv
        log_file = os.path.join(os.path.dirname(__file__), "prediction_log.csv")

        # Read CSV with safe parsing (skip bad lines)
        df = pd.read_csv(log_file, on_bad_lines='skip')

        # Ensure 'Confidence' exists
        if "Confidence" not in df.columns or "Anomaly" not in df.columns:
            return jsonify({"error": "Required columns not found in log file"}), 500

        # Convert 'Confidence' to float after stripping '%'
        df["Confidence"] = df["Confidence"].astype(str).str.replace("%", "", regex=True)
        df["Confidence"] = pd.to_numeric(df["Confidence"], errors="coerce")

        # Drop rows with invalid or missing confidence values
        df.dropna(subset=["Confidence"], inplace=True)

        # Filter high-risk entries
        threat_df = df[(df["Anomaly"] == "Yes") & (df["Confidence"] >= 80)]
        
        total_df = len(df["Anomaly"])

        if threat_df.empty:
            return jsonify({
                "threatType": "Privilege Escalation",
                "count": 0,
                "trend": "0%",
                "severity": "Low",
                "lastDetected": "N/A"
            })

        # Count of threats
        count = len(threat_df)

        # Last detected timestamp
        last_detected = threat_df["Timestamp"].max()

        # Trend calculation (simple placeholder)
        trend = "+15%" if count > 5 else "+5%"

        # Severity logic
        severity = "High" if count >= 10 else "Medium" if count >= 5 else "Low"

        # Prepare response
        threat_data = {
            "threatType": "Privilege Escalation",
            "count": count,
            "trend": trend,
            "severity": severity,
            "lastDetected": last_detected,
            "Total":total_df
        }

        return jsonify(threat_data)

    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/entities", methods=["GET"])
def get_entities():
    try:
        log_file = os.path.join(os.path.dirname(__file__), "prediction_log.csv")
        df = pd.read_csv(log_file, on_bad_lines="skip")

        # Clean and convert Confidence
        df["Confidence"] = df["Confidence"].astype(str).str.replace("%", "", regex=True)
        df["Confidence"] = pd.to_numeric(df["Confidence"], errors="coerce")

        # Convert PredictedRiskScore safely
        if "PredictedRiskScore" in df.columns:
            df["PredictedRiskScore"] = pd.to_numeric(df["PredictedRiskScore"], errors="coerce")

        df.dropna(subset=["Confidence"], inplace=True)

        # Ensure required columns
        required_cols = ["employee_id", "employee_name", "Timestamp", "Confidence", "Anomaly", "PredictedRiskScore"]
        for col in required_cols:
            if col not in df.columns:
                return jsonify({"error": f"Missing required column: {col}"}), 500

        # Mock employee details
        EMPLOYEE_INFO = {
            "emp001": {"department": "IT", "location": "New York", "role": "Security Analyst"},
            "emp003": {"department": "Engineering", "location": "San Francisco", "role": "Network Engineer"},
            "emp004": {"department": "Operations", "location": "Dallas", "role": "System Administrator"},
            "emp005": {"department": "Cybersecurity", "location": "Washington DC", "role": "Threat Analyst"},
            "emp006": {"department": "Infrastructure", "location": "Austin", "role": "DevOps Engineer"},
            "emp007": {"department": "Risk", "location": "Seattle", "role": "Security Officer"},
            "emp008": {"department": "IT", "location": "New York", "role": "SOC Analyst"},
            "emp009": {"department": "Cybersecurity", "location": "Chicago", "role": "Red Team Member"},
            "emp011": {"department": "IT", "location": "Boston", "role": "Incident Responder"},
            "emp012": {"department": "Finance", "location": "Chicago", "role": "Data Analyst"},
            "emp014": {"department": "Engineering", "location": "Denver", "role": "Firewall Specialist"},
            "emp015": {"department": "Cybersecurity", "location": "Miami", "role": "Malware Analyst"},
            "emp016": {"department": "IT", "location": "New York", "role": "Pentester"},
            "emp017": {"department": "Risk", "location": "Seattle", "role": "Forensic Expert"},
            "emp019": {"department": "Security", "location": "Houston", "role": "Log Analyst"},
            "emp020": {"department": "Infrastructure", "location": "San Diego", "role": "Cloud Engineer"},
            "emp021": {"department": "DevOps", "location": "Phoenix", "role": "Platform Engineer"},
            "emp022": {"department": "Cybersecurity", "location": "Los Angeles", "role": "SOC Lead"},
            "emp023": {"department": "Operations", "location": "Denver", "role": "Security Consultant"},
            "emp025": {"department": "Security", "location": "Atlanta", "role": "Blue Team Analyst"},
        }

        entity_list = []

        # Get latest log per employee
        latest_logs = df.sort_values("Timestamp").groupby("employee_id").tail(1)

        for _, row in latest_logs.iterrows():
            emp_id = row["employee_id"]
            emp_name = row["employee_name"]
            confidence = row["Confidence"]
            risk_score = row.get("PredictedRiskScore", 0.0)
            anomaly = row["Anomaly"]
            last_active = row["Timestamp"]

            emp_info = EMPLOYEE_INFO.get(emp_id, {
                "department": "Unknown",
                "location": "Unknown",
                "role": "Unknown"
            })

            trend = "up" if confidence >= 75 else "down"
            status = "online" if anomaly == "Yes" else "offline"
            rules_triggered = ["Rule A", "Rule B"] if anomaly == "Yes" else ["None"]

            entity = {
                "id": emp_id,
                "name": emp_name,
                "type": "user",
                "score": round(risk_score, 2),  # now from PredictedRiskScore column
                "department": emp_info["department"],
                "location": emp_info["location"],
                "role": emp_info["role"],
                "lastActive": last_active,
                "rulesTriggered": rules_triggered,
                "trend": trend,
                "status": status
            }

            entity_list.append(entity)

        return jsonify(entity_list)

    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/threats", methods=["GET"])
def get_threats():
    threats = [
        {
            "id": "threat-001",
            "name": "Privilege Escalation",
            "count": 23,
            "trend": "+15%",
            "severity": "High",
            "lastDetected": "2023-05-15T14:30:00Z",
            "affectedEntities": ["user-12", "server-34"]
        },
        {
            "id": "threat-002",
            "name": "Data Exfiltration",
            "count": 18,
            "trend": "+8%",
            "severity": "High",
            "lastDetected": "2023-05-15T12:15:00Z",
            "affectedEntities": ["db-56"]
        },
        {
            "id": "threat-003",
            "name": "Unauthorized Access",
            "count": 12,
            "trend": "-5%",
            "severity": "Medium",
            "lastDetected": "2023-05-14T09:45:00Z",
            "affectedEntities": ["user-12", "api-78"]
        }
    ]
    return jsonify(threats)



@app.route("/predict-risk", methods=["POST"])
def predict_risk():
    try:
        data = request.get_json()

        expected_features = [
            'dur', 'proto', 'service', 'state',
            'spkts', 'dpkts', 'sbytes', 'dbytes', 'rate',
            'ct_dst_sport_ltm', 'ct_dst_src_ltm', 'is_ftp_login',
            'ct_ftp_cmd', 'ct_flw_http_mthd', 'ct_src_ltm',
            'ct_srv_dst', 'is_sm_ips_ports'
        ]

        # Validate inputs
        missing = [f for f in expected_features if f not in data]
        if missing:
            return jsonify({"error": f"Missing input fields: {missing}"}), 400

        # DataFrame for prediction
        input_df = pd.DataFrame([data], columns=expected_features)

        # Model Prediction
        probability = model.predict_proba(input_df)[0][1]
        confidence = round(probability * 100, 2)
        risk_score = round(5 + probability * 45, 2)
        timestamp = datetime.now().isoformat()

        # Risk classification logic
        if confidence >= 80:
            label = 1
            explanation = "High risk behavior detected"
        elif confidence >= 75:
            label = 1
            explanation = "Moderate risk behavior detected"
        else:
            label = 0
            explanation = "Normal activity"

        # Alert logic
        alert_names = [
            "Suspicious Login Activity",
            "Unauthorized File Access",
            "Privilege Escalation Attempt",
            "Database Connection Anomaly"
        ]
        alert_ids = ["al01", "al02", "al03", "al04"]

        if explanation == "High risk behavior detected":
            alert_name = random.choice(alert_names)
            alert_id = random.choice(alert_ids)
        else:
            alert_name = None
            alert_id = None

        # Build result JSON
        result = {
            "employee_id": data.get("employee_id", "unknown"),
            "employee_name": data.get("employee_name", "unknown"),
            "PredictedRiskScore": risk_score,
            "Anomaly": "Yes" if label == 1 else "No",
            "Explanation": explanation,
            "Confidence": f"{confidence}%",
            "Timestamp": timestamp
        }

        # Logging
        log_file = os.path.join(os.path.dirname(__file__), "prediction_log.csv")

        log_columns = expected_features + [
            "employee_id", "employee_name",
            "PredictedRiskScore", "Anomaly", "Explanation",
            "Confidence", "Timestamp", "alert_name", "alert_id"
        ]

        log_data = {
            **{k: data.get(k, None) for k in expected_features},
            "employee_id": data.get("employee_id", "unknown"),
            "employee_name": data.get("employee_name", "unknown"),
            "PredictedRiskScore": risk_score,
            "Anomaly": "Yes" if label == 1 else "No",
            "Explanation": explanation,
            "Confidence": f"{confidence}%",
            "Timestamp": timestamp,
            "alert_name": alert_name,
            "alert_id": alert_id
        }

        file_exists = os.path.isfile(log_file)
        with open(log_file, "a", newline='') as f:
            writer = csv.DictWriter(f, fieldnames=log_columns)
            if not file_exists:
                writer.writeheader()
            writer.writerow(log_data)

        return jsonify(result)

    except Exception as e:
        return jsonify({"error": str(e)}), 400
    
    



        # Count of threats
        count = len(threat_df)

        # Last detected timestamp
        last_detected = threat_df["Timestamp"].max()

        # Trend calculation (simple placeholder)
        trend = "+15%" if count > 5 else "+5%"

        # Severity logic
        severity = "High" if count >= 10 else "Medium" if count >= 5 else "Low"

        # Prepare response
        threat_data = {
            "threatType": "Privilege Escalation",
            "count": count,
            "trend": trend,
            "severity": severity,
            "lastDetected": last_detected
        }

        return jsonify(threat_data)

    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/alert", methods=["GET"])
def get_alerts():
    try:
        df = pd.read_csv("prediction_log.csv")
        
        # 1. Filter out NaN Alert_IDs and keep only high risk alerts
        filtered_df = df[
            (df['Alert_ID'].notna()) & 
            (df['PredictedRiskScore'] > 42)  # Only high critical threats
        ]
        
        # 2. Convert to list of alerts
        alerts = []
        for _, row in filtered_df.iterrows():
            alerts.append({
                "alert_id": str(row['Alert_ID']),
                "risk_score": float(row['PredictedRiskScore']),
                "severity": "high"  # Since we're filtering for >42
            })
            
        return jsonify({
            "alerts": alerts,
            "stats": {
                "total_alerts": len(df),
                "high_critical_alerts": len(alerts),
                "filtered_out": len(df) - len(alerts)
            }
        })
        
    except Exception as e:
        return jsonify({"error": str(e)}), 500       


# Run the app
if __name__ == "__main__":
    app.run(debug=True, port=8000)