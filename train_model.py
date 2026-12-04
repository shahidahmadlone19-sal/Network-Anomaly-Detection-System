"""Train a small Isolation Forest on benign feature examples.
Replace/add examples with authorized benign traffic measurements for meaningful evaluation."""
import os, joblib
from sklearn.ensemble import IsolationForest
# columns: packet_count, byte_count, unique_destination_ports, syn_count, icmp_count
benign=[
[1,500,1,1,0],[3,1800,1,2,0],[5,3200,2,2,0],[2,900,1,1,0],
[8,6000,3,4,1],[4,2400,1,2,0],[10,8000,2,5,0],[6,4000,2,3,1],
[2,1100,1,1,0],[12,9000,3,6,0],[7,5000,2,3,0],[3,1600,1,1,1]
]
model=IsolationForest(contamination=0.1,random_state=42)
model.fit(benign)
os.makedirs("models",exist_ok=True)
joblib.dump(model,"models/isolation_forest.joblib")
print("Saved models/isolation_forest.joblib")
print("Note: illustrative starter data; replace with representative authorized benign data before reporting model performance.")
