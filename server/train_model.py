import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import MinMaxScaler, OneHotEncoder
from sklearn.compose import ColumnTransformer
from sklearn.pipeline import Pipeline
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report
import joblib
import os

# Step 1: Load dataset
dataset_path = os.path.join(os.path.dirname(__file__), "second.csv")
df = pd.read_csv(dataset_path)

# Step 2: Define features and target
feature_cols = [
    'dur', 'proto', 'service', 'state',
    'spkts', 'dpkts', 'sbytes', 'dbytes', 'rate',
    'ct_dst_sport_ltm', 'ct_dst_src_ltm', 'is_ftp_login',
    'ct_ftp_cmd', 'ct_flw_http_mthd', 'ct_src_ltm',
    'ct_srv_dst', 'is_sm_ips_ports'
]

target_col = 'label'  # 0 = normal, 1 = anomaly/attack

# Check if all columns are present
missing = [col for col in feature_cols + [target_col] if col not in df.columns]
if missing:
    raise KeyError(f"❌ Missing columns in CSV: {missing}")

# Drop rows with missing values in required columns
df = df[feature_cols + [target_col]].dropna()

# Step 3: Feature types
numeric_features = [
    'dur', 'spkts', 'dpkts', 'sbytes', 'dbytes', 'rate',
    'ct_dst_sport_ltm', 'ct_dst_src_ltm', 'ct_ftp_cmd',
    'ct_flw_http_mthd', 'ct_src_ltm', 'ct_srv_dst', 'is_sm_ips_ports'
]
categorical_features = ['proto', 'service', 'state']
binary_features = ['is_ftp_login']

# Step 4: Preprocessing pipeline
preprocessor = ColumnTransformer(transformers=[
    ('num', MinMaxScaler(), numeric_features),
    ('cat', OneHotEncoder(handle_unknown='ignore'), categorical_features),
    ('bin', 'passthrough', binary_features)
])

# Step 5: Define full pipeline with RandomForestClassifier
pipeline = Pipeline(steps=[
    ('preprocessor', preprocessor),
    ('classifier', RandomForestClassifier(n_estimators=100, class_weight='balanced', random_state=42))
])

# Step 6: Split data for evaluation
X = df[feature_cols]
y = df[target_col]
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, stratify=y, random_state=42)


backend_path = os.path.dirname(__file__)
from sklearn.model_selection import GridSearchCV

# Define the parameter grid to search
param_grid = {
    'classifier__n_estimators': [100, 200],
    'classifier__max_depth': [None, 10, 20],
    'classifier__min_samples_split': [2, 5],
    'classifier__min_samples_leaf': [1, 2],
    'classifier__max_features': ['sqrt', 'log2']
}

# Create GridSearchCV object
grid_search = GridSearchCV(
    estimator=pipeline,
    param_grid=param_grid,
    cv=3,
    scoring='f1_macro',
    verbose=2,
    n_jobs=-1
)

print("🚀 Starting hyperparameter tuning with GridSearchCV...")

# Fit to training data
grid_search.fit(X_train, y_train)

# Best parameters and model
print("\n🔍 Best Parameters Found:")
print(grid_search.best_params_)

# Use the best model
best_model = grid_search.best_estimator_

# Evaluate on test set
y_pred = best_model.predict(X_test)
print("\n📊 Classification Report (Best Model):\n")
print(classification_report(y_test, y_pred, target_names=["Normal", "Anomalous"]))

# Save best model
joblib.dump(best_model, os.path.join(backend_path, "model.pkl"))
print("✅ Tuned RandomForest model saved as model.pkl")