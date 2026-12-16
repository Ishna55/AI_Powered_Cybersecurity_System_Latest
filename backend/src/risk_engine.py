"""Combine detector outputs with a continuous model trained on synthetic scores."""
from pathlib import Path
import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
ROOT=Path(__file__).resolve().parent.parent
MODEL_PATH=ROOT/"models"/"risk_meta_model.joblib"
FEATURES=["message_score","url_score","phone_score","available_signals","high_signals","medium_signals","max_score","mean_score","score_spread","message_present","url_present","phone_present"]
class RiskEngine:
    def __init__(self,path=MODEL_PATH):
        self.path=Path(path); self.model=None; self.metadata={}
        if self.path.exists():
            try:
                b=joblib.load(self.path); self.model=b["model"]; self.metadata=b.get("metadata",{})
            except Exception: self.model=None
    @property
    def is_trained(self): return self.model is not None
    def _vector(self,signals):
        vals={k:int(v.get("risk_score",0)) for k,v in signals.items()}
        scores=list(vals.values())
        f={"message_score":vals.get("message",0),"url_score":vals.get("url",0),"phone_score":vals.get("phone",0),"available_signals":len(vals),"high_signals":sum(x>=70 for x in scores),"medium_signals":sum(40<=x<70 for x in scores),"max_score":max(scores,default=0),"mean_score":float(np.mean(scores)) if scores else 0,"score_spread":max(scores)-min(scores) if scores else 0,"message_present":int("message" in vals),"url_present":int("url" in vals),"phone_present":int("phone" in vals)}
        return np.array([[f[k] for k in FEATURES]],dtype=float),f
    def combine(self,signals):
        x,features=self._vector(signals); scores=[int(v.get("risk_score",0)) for v in signals.values()]
        score=round(
            .7*max(scores)+.3*(sum(scores)/len(scores))
            +(8 if sum(value>=40 for value in scores)>=2 else 0)
        ) if scores else 0
        engine="continuous_weighted_scoring"
        engine_version="1.0-continuous-weighted"
        if self.model is not None and self.metadata.get("model_type")=="continuous_regressor":
            prediction=float(self.model.predict(x)[0])
            score=round(float(np.clip(prediction,0,100)))
            engine="random_forest_regressor"
            engine_version=self.metadata.get("model_version","continuous-regressor")
        level="High" if score>=70 else "Medium" if score>=40 else "Low"
        reasons=[]
        for name,result in signals.items(): reasons.extend(f'{name.title()}: {reason}' for reason in result.get('reasons',[]))
        if len([s for s in scores if s>=40])>=2: reasons.insert(0,"Multiple independent input types contain elevated signals; corroboration increases concern.")
        return {"type":"combined","risk_score":score,"risk_level":level,"classification":"High-risk activity detected" if level=="High" else "Potentially suspicious activity" if level=="Medium" else "No strong indicators detected","engine":engine,"engine_version":engine_version,"model_features":features,"reasons":reasons[:14] or ["No signals supplied."],"signals_analyzed":list(signals),"disclaimer":"Prototype risk score is estimated from synthetic training data and detector outputs. It is not a calibrated probability or a guarantee of safety."}

_default=RiskEngine()
def combine_risks(signals): return _default.combine(signals)
