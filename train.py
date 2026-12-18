import random,csv,joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report
from pathlib import Path
BASE=Path(__file__).resolve().parent
FEATURES=['size_mb','external','authorized','after_hours','sensitive','attempts']
def train():
 r=random.Random(42); rows=[]
 for _ in range(2400):
  x=[round(r.uniform(0,500),2),r.randrange(2),r.randrange(2),r.randrange(2),r.randrange(2),r.randint(1,15)]
  s=3*x[1]+4*(1-x[2])+2*x[3]+4*x[4]+2*(x[0]>200)+2*(x[5]>8)
  rows.append(x+[int(s>=8)])
 with (BASE/'dataset.csv').open('w',newline='') as f:
  w=csv.writer(f);w.writerow(FEATURES+['leakage']);w.writerows(rows)
 X=[x[:-1] for x in rows];y=[x[-1] for x in rows]
 a,b,c,d=train_test_split(X,y,test_size=.25,random_state=42,stratify=y)
 m=RandomForestClassifier(n_estimators=100,random_state=42);m.fit(a,c)
 print(classification_report(d,m.predict(b)));joblib.dump(m,BASE/'model.joblib')
if __name__=='__main__':train()
