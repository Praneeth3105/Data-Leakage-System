from flask import Flask,render_template,request,jsonify,Response
from pathlib import Path
import csv,io,re,joblib,sqlite3,math
from datetime import datetime,timezone
from train import train,FEATURES
BASE=Path(__file__).resolve().parent
if not (BASE/'model.joblib').exists():train()
model=joblib.load(BASE/'model.joblib');app=Flask(__name__);app.config['MAX_CONTENT_LENGTH']=2*1024*1024
DB=BASE/'history.db'
with sqlite3.connect(DB) as c:c.execute('CREATE TABLE IF NOT EXISTS events(time TEXT, status TEXT, score REAL, reasons TEXT)')
PATTERNS={'Password':r'(?i)\bpassword\s*[:=]\s*\S+','API key':r'(?i)\b(?:api[_ -]?key|secret[_ -]?key)\s*[:=]\s*\S+','Confidential marker':r'(?i)\b(?:confidential|restricted|internal only)\b','Email address':r'[\w.+-]+@[\w.-]+\.[a-zA-Z]{2,}'}
def analyze(d):
 text=str(d.get('content',''))[:20000]; hits=[k for k,p in PATTERNS.items() if re.search(p,text)]
 x=[float(d[k]) for k in FEATURES];x[4]=max(x[4],int(bool(hits)))
 if not all(math.isfinite(v) for v in x) or not 0<=x[0]<=1000000 or not 1<=x[5]<=1000000 or any(v not in (0,1) for v in x[1:5]):raise ValueError('Invalid activity values')
 score=round(float(model.predict_proba([x])[0][1])*100,1);status='Suspicious' if score>=50 else 'Safe';reasons=hits+[label for flag,label in [(x[1],'External destination'),(not x[2],'Unauthorized activity'),(x[3],'After hours'),(x[4],'Sensitive content'),(x[0]>200,'Large transfer'),(x[5]>8,'Repeated attempts')] if flag]
 return dict(time=datetime.now(timezone.utc).isoformat(timespec='seconds'),status=status,score=score,reasons=', '.join(reasons) or 'No flagged indicators')
def save(rows):
 with sqlite3.connect(DB) as c:c.executemany('INSERT INTO events VALUES (:time,:status,:score,:reasons)',rows)
@app.get('/')
def home():return render_template('index.html')
@app.post('/api/check')
def check():
 try:
  r=analyze(request.get_json());save([r]);return jsonify(r)
 except (ValueError,KeyError,TypeError):return jsonify(error='Check all activity fields'),400
@app.post('/api/upload')
def upload():
 try:
  reader=csv.DictReader(io.StringIO(request.files['file'].read().decode('utf-8-sig')));rows=[]
  for i,d in enumerate(reader):
   if i>=1000:raise ValueError('Maximum 1000 rows')
   rows.append(analyze(d))
  save(rows);return jsonify(rows)
 except (ValueError,KeyError,TypeError):return jsonify(error='Invalid CSV. Use sample_upload.csv; maximum 1000 rows.'),400
@app.get('/api/history')
def history():
 with sqlite3.connect(DB) as c:
  c.row_factory=sqlite3.Row;return jsonify([dict(r) for r in c.execute('SELECT * FROM events ORDER BY rowid DESC LIMIT 200')])
@app.get('/download')
def download():
 with sqlite3.connect(DB) as c:rows=c.execute('SELECT * FROM events ORDER BY rowid DESC').fetchall()
 s=io.StringIO();w=csv.writer(s);w.writerow(['time','status','score','reasons']);w.writerows(rows);return Response(s.getvalue(),mimetype='text/csv',headers={'Content-Disposition':'attachment; filename=security_report.csv'})
if __name__=='__main__':app.run(host='127.0.0.1',port=5000)
