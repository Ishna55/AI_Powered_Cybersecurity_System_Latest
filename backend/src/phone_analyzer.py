"""Phone-number format and anomaly analysis; not a caller identity/reputation lookup."""
from pathlib import Path
import re, joblib
import numpy as np
from sklearn.ensemble import IsolationForest

ROOT=Path(__file__).resolve().parent.parent
MODEL_PATH=ROOT/"models"/"phone_anomaly_model.joblib"

def normalize_phone_number(value):
    if not isinstance(value, str):
        raise ValueError("Provide the caller number as a string.")
    candidate = value.strip()
    if not candidate or re.fullmatch(r"\+?[0-9\s().-]+", candidate) is None:
        raise ValueError("Provide a phone number containing 7-15 digits and only an optional leading '+', spaces, parentheses, periods, or hyphens.")
    digits = re.sub(r"\D", "", candidate)
    if not 7 <= len(digits) <= 15:
        raise ValueError("Phone numbers must contain between 7 and 15 digits.")
    return ("+" if candidate.startswith("+") else "") + digits

def extract_phone_features(value):
    raw=str(value).strip(); digits=re.sub(r"\D", "", raw)
    if not digits: return digits, None
    counts=[digits.count(str(i)) for i in range(10)]
    transitions=sum(1 for a,b in zip(digits,digits[1:]) if int(b)==(int(a)+1)%10)
    reverse=sum(1 for a,b in zip(digits,digits[1:]) if int(b)==(int(a)-1)%10)
    longest=max((len(m.group(0)) for m in re.finditer(r"(\d)\1*",digits)),default=1)
    unique=len(set(digits)); length=len(digits)
    features=[length, unique, max(counts)/length, longest/length, transitions/max(1,length-1), reverse/max(1,length-1), int(raw.count("+")>1 or ("+" in raw and not raw.startswith("+"))), int(length<7 or length>15), int(digits.startswith("000")), int(digits==digits[::-1])]
    return digits, np.array(features,dtype=float)

class PhoneAnalyzer:
    def __init__(self,path=MODEL_PATH):
        self.path=Path(path); self.model=None; self.metadata={}
        if self.path.exists():
            try:
                b=joblib.load(self.path); self.model=b["model"]; self.metadata=b.get("metadata",{})
            except Exception: self.model=None
    @property
    def is_trained(self): return self.model is not None
    def analyze(self,value):
        digits, features=extract_phone_features(value)
        if features is None:
            return {"type":"phone","risk_score":50,"risk_level":"Medium","classification":"Invalid phone number format","reasons":["No digits were found."],"model_status":"not_scored"}
        reasons=[]
        if len(digits)<7 or len(digits)>15: reasons.append("Number length is outside the common international range.")
        if len(set(digits))<=2 and len(digits)>=7: reasons.append("The number contains a highly repetitive digit pattern.")
        if features[3]>=0.5: reasons.append("A repeated digit run occupies a large part of the number.")
        if features[4]>=0.6 or features[5]>=0.6: reasons.append("The number contains an unusually long ascending or descending sequence.")
        if features[6]: reasons.append("The plus-sign formatting is unusual.")
        if self.model is None:
            return {"type":"phone","risk_score":0,"risk_level":"Unknown","classification":"Phone anomaly model unavailable","normalized_digits":digits,"reasons":["Train the phone anomaly model by running python train.py."],"model_status":"unavailable"}
        decision=float(self.model.decision_function(features.reshape(1,-1))[0])
        is_anomaly=int(self.model.predict(features.reshape(1,-1))[0]) == -1
        # Report an anomaly indicator, not a probability of scam. Ordinary sequential
        # digits alone should not make a number high-risk.
        score=55 if is_anomaly else 10
        if len(digits)<7 or len(digits)>15: score=max(score,45)
        if len(set(digits))<=2 and len(digits)>=7: score=max(score,65)
        if features[3]>=0.7: score=max(score,55)
        level="High" if score>=70 else "Medium" if score>=40 else "Low"
        if not reasons: reasons.append("No unusual number-pattern indicators were identified.")
        reasons.insert(0,"Isolation Forest marked the digit pattern as " + ("an outlier relative to the synthetic baseline." if is_anomaly else "within the synthetic baseline."))
        return {"type":"phone","risk_score":score,"risk_level":level,"classification":"Unusual number pattern" if score>=40 else "No strong number-pattern anomaly","normalized_digits":digits,"anomaly_score":round(-decision,4),"model_version":self.metadata.get("model_version","unknown"),"reasons":reasons,"disclaimer":"This model detects unusual digit patterns only. It cannot determine whether a caller is a scammer, identify the owner, or check spam reports/reputation. A normal-looking number can still be fraudulent."}

_default=PhoneAnalyzer()
def analyze_phone(value): return _default.analyze(value)
