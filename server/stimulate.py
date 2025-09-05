import pandas as pd
import requests
import time
from datetime import datetime

API_URL = "http://localhost:8000/predict-risk"

# Load logs
log_df = pd.read_csv("employee_logs_balanced.csv")

# Loop and simulate
for _, row in log_df.iterrows():
    data = row.to_dict()
    data["timestamp"] = datetime.now().isoformat()  # update timestamp to now

    try:
        response = requests.post(API_URL, json=data)
        print(f"{data['employee_id']} - {data['employee_name']} → {response.json()}")
    except Exception as e:
        print(f"{data['employee_id']} ❌ Request failed: {e}")

    time.sleep(1)  # delay between requests