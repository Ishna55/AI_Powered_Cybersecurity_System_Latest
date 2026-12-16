"""Train and evaluate the message, URL, phone-anomaly and combined risk models.
Run: python train.py
Synthetic URL/risk/phone data are educational bootstrap data, not production evidence.
"""
from pathlib import Path
import csv, json, random, math
import numpy as np
import joblib
from sklearn.model_selection import train_test_split
from sklearn.metrics import (classification_report, confusion_matrix,
                             accuracy_score, mean_absolute_error,
                             mean_squared_error, r2_score)
from sklearn.ensemble import (RandomForestClassifier, RandomForestRegressor,
                              IsolationForest)
from src.message_detector import build_model
from src.url_detector import extract_url_features, FEATURE_NAMES as URL_FEATURES
from src.phone_analyzer import extract_phone_features
from src.risk_engine import FEATURES as RISK_FEATURES

ROOT=Path(__file__).resolve().parent

def evaluate(y_true,y_pred,names):
    return {"accuracy":round(float(accuracy_score(y_true,y_pred)),4),"classification_report":classification_report(y_true,y_pred,target_names=names,output_dict=True,zero_division=0),"confusion_matrix":confusion_matrix(y_true,y_pred).tolist()}

def train_messages():
    with (ROOT/"data/message_dataset.csv").open(encoding="utf-8-sig",newline="") as f:
        rows=[(r["text"].strip(),int(r["label"])) for r in csv.DictReader(f) if r.get("text") and r.get("label") in {"0","1"}]
    X=[r[0] for r in rows]; y=[r[1] for r in rows]
    if len(set(y))!=2: raise ValueError("Message CSV needs labels 0 and 1.")
    a,b,c,d=train_test_split(X,y,test_size=.25,random_state=42,stratify=y)
    m=build_model().fit(a,c); pred=m.predict(b); report=evaluate(d,pred,["legitimate","potential_scam"])
    final=build_model().fit(X,y); meta={"model_version":"2.1-word-char-tfidf-logistic-regression","training_rows":len(X),"evaluation_rows":len(d),"split":"75/25 stratified holdout","dataset_note":"Small manually authored demo dataset; not representative of real-world SMS." ,**report}
    joblib.dump({"model":final,"metadata":meta},ROOT/"models/message_model.joblib"); (ROOT/"reports/message_model_evaluation.json").write_text(json.dumps(meta,indent=2))
    print("Message model:",meta["accuracy"])

def make_url_data(n=5000):
    rng=random.Random(731); rows=[]; labels=[]
    safe_domains=["wikipedia.org","cmrit.ac.in","github.com","microsoft.com","incometax.gov.in","amazon.in","example.org","weather.com","openai.com","bbc.com"]
    bad_hosts=["secure-bank-login","account-verify-now","free-prize-claim","urgent-kyc-update","wallet-support-check","signin-payment-alert"]
    paths=["/","/about","/products","/help/contact","/news/latest","/docs/index"]
    for i in range(n):
        if i%2==0:
            host=rng.choice(safe_domains); path=rng.choice(paths); scheme="https"
            url=f"{scheme}://{host}{path}"
            if rng.random()<.15: url += "?ref="+str(rng.randint(10,99999))
            label=0
        else:
            host=rng.choice(bad_hosts)+"-"+rng.choice(["account","portal","secure","service"])+"."+rng.choice(["com","net","site","click","top"])
            scheme=rng.choice(["http","http","https"]); path=rng.choice(["/login/verify","/update/kyc","/claim/prize","/wallet/confirm","/secure/payment"])
            if rng.random()<.25: host="login."+host
            url=f"{scheme}://{host}{path}"
            if rng.random()<.25: url += "?session="+str(rng.randint(10000,999999))
            label=1
        features,_=extract_url_features(url); rows.append([features[k] for k in URL_FEATURES]); labels.append(label)
    return np.asarray(rows,float),np.asarray(labels,int)

def train_urls():
    X,y=make_url_data(); a,b,c,d=train_test_split(X,y,test_size=.25,random_state=42,stratify=y)
    model=RandomForestClassifier(n_estimators=250,max_depth=12,min_samples_leaf=2,class_weight="balanced",random_state=42,n_jobs=-1).fit(a,c)
    report=evaluate(d,model.predict(b),["less_phishing_like","phishing_like"])
    final=RandomForestClassifier(n_estimators=250,max_depth=12,min_samples_leaf=2,class_weight="balanced",random_state=42,n_jobs=-1).fit(X,y)
    meta={"model_version":"1.0-url-feature-random-forest","training_rows":len(y),"evaluation_rows":len(d),"features":URL_FEATURES,"dataset_note":"Synthetic URLs generated from hand-authored benign and phishing-like templates. Metrics measure separation of those templates only." ,**report}
    joblib.dump({"model":final,"metadata":meta},ROOT/"models/url_model.joblib"); (ROOT/"reports/url_model_evaluation.json").write_text(json.dumps(meta,indent=2)); print("URL model:",meta["accuracy"])

def make_phone_baseline(n=6000):
    rng=random.Random(912); rows=[]
    for _ in range(n):
        # Random plausible digit strings as a neutral digit-pattern baseline; no carrier/country validation.
        length=rng.randint(7,15); first=str(rng.randrange(10)); digits=first+"".join(str(rng.randrange(10)) for _ in range(length-1))
        _,f=extract_phone_features(digits); rows.append(f)
    return np.asarray(rows,float)

def train_phones():
    X=make_phone_baseline(); model=IsolationForest(n_estimators=250,contamination=.04,random_state=42).fit(X)
    # Holdout anomaly separation report against deliberately injected pattern outliers.
    normal=X[:1000]; outliers=[]
    for s in ["9999999999","1234567890","9876543210","0000000000","1111111111","1212121212","8888888888"]*100:
        _,f=extract_phone_features(s); outliers.append(f)
    test=np.vstack([normal,np.asarray(outliers)]); truth=np.array([0]*len(normal)+[1]*len(outliers)); pred=(model.predict(test)==-1).astype(int)
    report=evaluate(truth,pred,["baseline_pattern","injected_pattern_anomaly"])
    meta={"model_version":"1.0-phone-isolation-forest-pattern-anomaly","training_rows":len(X),"features":["length","unique_digits","max_digit_frequency","longest_repeat_ratio","ascending_ratio","descending_ratio","bad_plus_format","out_of_range_length","leading_zeros","palindrome"],"dataset_note":"Synthetic random digit-pattern baseline; detects unusual digit patterns only, not scam callers or phone reputation.",**report}
    joblib.dump({"model":model,"metadata":meta},ROOT/"models/phone_anomaly_model.joblib"); (ROOT/"reports/phone_anomaly_evaluation.json").write_text(json.dumps(meta,indent=2)); print("Phone anomaly holdout:",meta["accuracy"])

def train_risk():
    rng=np.random.default_rng(441); X=[]; y=[]
    for _ in range(12000):
        vals={k:(int(rng.integers(0,101)) if rng.random()<.72 else None) for k in ["message","url","phone"]}
        scores=[v for v in vals.values() if v is not None]
        if not scores: vals["message"]=int(rng.integers(0,101)); scores=[vals["message"]]
        high=sum(s>=70 for s in scores); med=sum(40<=s<70 for s in scores)
        maximum=max(scores); mean=float(np.mean(scores)); spread=max(scores)-min(scores)
        row=[vals.get("message") or 0,vals.get("url") or 0,vals.get("phone") or 0,len(scores),high,med,maximum,mean,spread,int(vals["message"] is not None),int(vals["url"] is not None),int(vals["phone"] is not None)]
        # Continuous synthetic labels preserve distinctions between low, medium, and high inputs.
        score=min(100, .7*maximum+.3*mean + (8 if high+med>=2 else 0))
        X.append(row); y.append(score)
    X=np.asarray(X,float); y=np.asarray(y,float); a,b,c,d=train_test_split(X,y,test_size=.25,random_state=42)
    model=RandomForestRegressor(n_estimators=300,max_depth=16,min_samples_leaf=2,random_state=42,n_jobs=-1).fit(a,c)
    predictions=model.predict(b)
    report={
        "mean_absolute_error":round(float(mean_absolute_error(d,predictions)),3),
        "root_mean_squared_error":round(float(np.sqrt(mean_squared_error(d,predictions))),3),
        "r2_score":round(float(r2_score(d,predictions)),4),
    }
    final=RandomForestRegressor(n_estimators=300,max_depth=16,min_samples_leaf=2,random_state=42,n_jobs=-1).fit(X,y)
    meta={"model_version":"2.0-risk-random-forest-regressor","model_type":"continuous_regressor","training_rows":len(y),"evaluation_rows":len(d),"features":RISK_FEATURES,"dataset_note":"Synthetic feature combinations labelled by a transparent continuous scoring rule; these scores are educational indicators, not verified fraud-risk labels.",**report}
    joblib.dump({"model":final,"metadata":meta},ROOT/"models/risk_meta_model.joblib"); (ROOT/"reports/risk_model_evaluation.json").write_text(json.dumps(meta,indent=2)); print("Risk meta-model MAE:",meta["mean_absolute_error"])

if __name__=="__main__":
    (ROOT/"models").mkdir(exist_ok=True); (ROOT/"reports").mkdir(exist_ok=True)
    train_messages(); train_urls(); train_phones(); train_risk()
    print("All backend ML models trained. Review reports/ before presenting metrics.")
