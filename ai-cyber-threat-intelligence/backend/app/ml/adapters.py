import pandas as pd

class BaseDatasetAdapter:
    name="base"
    label_candidates=("label","attack_cat","class","target")
    def identify(self, columns): return False
    def label_column(self, df):
        return next((c for c in self.label_candidates if c in df.columns),None)
    def prepare(self, df):
        if df.empty: raise ValueError("Dataset contains no records")
        label=self.label_column(df)
        # Never expose target labels as unsupervised model inputs.
        target_columns=[c for c in df.columns if str(c).lower() in {x.lower() for x in self.label_candidates}]
        features=df.drop(columns=target_columns,errors="ignore").copy() if target_columns else df.copy()
        features=features.drop(columns=[c for c in features.columns if str(c).lower() in {"id","row_id","flow_id"}],errors="ignore")
        features=features.replace([float("inf"),float("-inf")],pd.NA)
        return features,label
    def metadata(self, df):
        label=self.label_column(df)
        return {"adapter":self.name,"label_column":label,"rows":len(df),"columns":len(df.columns),"features_exclude_label":True,"label_distribution":df[label].astype(str).value_counts().head(30).to_dict() if label else {}}
class UNSWNB15Adapter(BaseDatasetAdapter):
    name="UNSW-NB15"
    def identify(self, columns): return {"dur","proto","spkts","dpkts","sbytes","dbytes"}.issubset({str(c).lower() for c in columns})
    def label_column(self,df): return next((c for c in ["label","attack_cat"] if c in df.columns),None)
class NSLKDDAdapter(BaseDatasetAdapter):
    name="NSL-KDD"
    def identify(self,columns): return len(columns)>=40 and ("KDDTrain+" in " ".join(map(str,columns)) or "protocol_type" in columns or "protocol_type" in [str(c).lower() for c in columns])
    def label_column(self,df): return next((c for c in ["label","class"] if c in df.columns),None)
class GenericSecurityDatasetAdapter(BaseDatasetAdapter):
    name="generic"
    def identify(self,columns): return True

def choose_adapter(df):
    cols=list(df.columns)
    # Normalize common UNSW and NSL-KDD names while preserving original data columns.
    if UNSWNB15Adapter().identify(cols): return UNSWNB15Adapter()
    if NSLKDDAdapter().identify(cols): return NSLKDDAdapter()
    return GenericSecurityDatasetAdapter()
