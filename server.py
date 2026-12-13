import os,sqlite3,secrets,time,hashlib,hmac,json
from flask import Flask,request,session,send_from_directory,abort
app=Flask(__name__); app.secret_key=os.environ['SESSION_SECRET']; app.config.update(SESSION_COOKIE_HTTPONLY=True,SESSION_COOKIE_SAMESITE='Strict',SESSION_COOKIE_SECURE=os.getenv('COOKIE_SECURE','1')=='1'); ADMIN=os.environ['ADMIN_PASSWORD']; DB=os.getenv('DB_PATH','study.db'); rooms=['노동법 1','노동법 2','행정쟁송법','인사노무관리','경영조직론','자유 스터디']
def db():
 c=sqlite3.connect(DB);c.row_factory=sqlite3.Row;return c
with db() as c:c.executescript('CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY,nick TEXT,hash TEXT,admin INTEGER DEFAULT 0,banned INTEGER DEFAULT 0,room TEXT,last REAL DEFAULT 0,muted INTEGER DEFAULT 0); CREATE TABLE IF NOT EXISTS attendance(id TEXT,day TEXT,seconds INTEGER,PRIMARY KEY(id,day)); CREATE TABLE IF NOT EXISTS signals(n INTEGER PRIMARY KEY AUTOINCREMENT,dest TEXT,src TEXT,payload TEXT);')
with db() as c:
 for name,typ in [('payer','TEXT DEFAULT ""'),('expires','REAL DEFAULT 0'),('approved','INTEGER DEFAULT 0')]:
  if name not in [r[1] for r in c.execute('PRAGMA table_info(users)')]:c.execute(f'ALTER TABLE users ADD COLUMN {name} {typ}')
 c.execute('CREATE TABLE IF NOT EXISTS payments(n INTEGER PRIMARY KEY, id TEXT, amount INTEGER, paid_at REAL, expires REAL)')
with db() as c:
 c.execute('CREATE TABLE IF NOT EXISTS study_rooms(id TEXT PRIMARY KEY,title TEXT,subject TEXT,pin TEXT,capacity INTEGER,owner TEXT)')
def room_list(c):
 return [dict(x) for x in c.execute("SELECT r.id,r.title,r.subject,r.capacity,r.owner,(r.pin!='') AS locked,(SELECT count(*) FROM users u WHERE u.room=r.id AND u.banned=0 AND (u.admin=1 OR (u.approved=1 AND u.expires>?)) AND u.last>?) AS count FROM study_rooms r",(time.time(),time.time()-15))]
@app.post('/create')
def create():
 u=auth();d=request.json;title=str(d.get('title','')).strip();subject=d.get('subject');pin=d.get('pin','');cap=d.get('capacity')
 if not title or len(title)>80 or subject not in rooms or not isinstance(pin,str) or (pin and (len(pin)!=2 or any(x not in '0123456789' for x in pin))) or type(cap)!=int or cap not in [2,3,4,5,6,10]:abort(400)
 rid=secrets.token_hex(12)
 with db() as c:c.execute('INSERT INTO study_rooms VALUES(?,?,?,?,?,?)',(rid,title,subject,pin,cap,u['id']))
 return {'id':rid}
def active(u):return u['admin'] or (u['approved'] and u['expires']>time.time())
def digest(p,s):return hashlib.scrypt(p.encode(),salt=bytes.fromhex(s),n=16384,r=8,p=1).hex()
def auth():
 with db() as c:u=c.execute('SELECT * FROM users WHERE id=?',(session.get('id',''),)).fetchone()
 if not u or u['banned'] or not active(u):abort(403)
 return u
@app.get('/')
def home():return send_from_directory('.', 'index.html')
@app.post('/login')
def login():
 d=request.json; nick=str(d.get('nick','')).strip()[:40];p=str(d.get('password','')); admin=bool(d.get('admin')); 
 if not nick or len(p)<8 or len(p)>256:abort(400)
 if admin and not hmac.compare_digest(p,ADMIN):abort(403)
 uid='admin' if admin else nick.casefold()
 if uid=='admin' and not admin:abort(403)
 payer=str(d.get('payer','')).strip()[:40]
 with db() as c:
  u=c.execute('SELECT * FROM users WHERE id=?',(uid,)).fetchone()
  if u:
   if u['banned']:abort(403)
   if not admin:
    s,h=u['hash'].split(':');
    if not hmac.compare_digest(digest(p,s),h):abort(403)
  else:
   if not admin and not payer:abort(400)
   s=secrets.token_hex(16);c.execute('INSERT INTO users(id,nick,hash,admin,payer) VALUES(?,?,?,?,?)',(uid,nick,s+':'+digest(p,s),int(admin),payer))
  u=c.execute('SELECT * FROM users WHERE id=?',(uid,)).fetchone()
  if not active(u):
   session.clear();return {'pending':True,'message':'승인 대기 또는 이용기간 만료 · 월 5,000원 입금 후 관리자에게 확인 요청'}
 session['id']=uid;return {'id':uid,'admin':admin,'rooms':rooms}
@app.post('/room')
def room():
 u=auth();r=request.json.get('room');pin=request.json.get('pin','')
 with db() as c:
  c.execute('BEGIN IMMEDIATE')
  if r is not None:
   v=c.execute('SELECT * FROM study_rooms WHERE id=?',(r,)).fetchone()
   if not v:abort(404)
   if not u['admin'] and v['owner']!=u['id'] and v['pin'] and v['pin']!=pin:abort(401)
   n=c.execute('SELECT count(*) FROM users WHERE room=? AND id!=? AND banned=0 AND (admin=1 OR (approved=1 AND expires>?)) AND last>?',(r,u['id'],time.time(),time.time()-15)).fetchone()[0]
   if n>=v['capacity'] and not u['admin']:abort(409)
  c.execute('UPDATE users SET room=?,last=? WHERE id=?',(r,time.time(),u['id']))
  c.execute('DELETE FROM signals WHERE dest=? OR src=?',(u['id'],u['id']))
 return {'ok':True}
@app.post('/poll')
def poll():
 u=auth();now=time.time();day=time.strftime('%Y-%m-%d',time.gmtime(now+32400));delta=int(max(0,min(6,now-u['last']))) if u['room'] and now-u['last']<15 else 0
 with db() as c:
  c.execute('UPDATE users SET last=? WHERE id=?',(now,u['id']));
  if delta:c.execute('INSERT INTO attendance VALUES(?,?,?) ON CONFLICT(id,day) DO UPDATE SET seconds=seconds+excluded.seconds',(u['id'],day,delta))
  members=[dict(x) for x in c.execute('SELECT id,nick,admin,muted FROM users WHERE room=? AND banned=0 AND (admin=1 OR (approved=1 AND expires>CAST(strftime("%s","now") AS REAL))) AND last>?',(u['room'],now-15))]; sig=[dict(x) for x in c.execute('SELECT * FROM signals WHERE dest=?',(u['id'],))];c.execute('DELETE FROM signals WHERE dest=?',(u['id'],));records=[dict(x) for x in c.execute('SELECT attendance.*,users.nick FROM attendance JOIN users USING(id) WHERE ? OR id=? ORDER BY day DESC',(u['admin'],u['id']))];users=[dict(x) for x in c.execute('SELECT id,nick,banned,muted,room,payer,approved,expires FROM users WHERE admin=0')] if u['admin'] else []
 with db() as c: listing=room_list(c)
 return dict(rooms=listing,members=members,signals=sig,records=records,users=users,muted=u['muted'],room=u['room'])
@app.post('/signal')
def signal():
 u=auth();d=request.json
 with db() as c:
  v=c.execute('SELECT * FROM users WHERE id=?',(d['dest'],)).fetchone()
  if not v or v['banned'] or not active(v) or not u['room'] or v['room']!=u['room']:abort(403)
  c.execute('INSERT INTO signals(dest,src,payload) VALUES(?,?,?)',(v['id'],u['id'],json.dumps(d['payload'])))
 return {'ok':True}
@app.post('/admin')
def manage():
 u=auth();d=request.json
 if not u['admin']:abort(403)
 with db() as c:
  if d['action']=='ban':c.execute('UPDATE users SET banned=1,room=NULL WHERE id=? AND admin=0',(d['id'],))
  elif d['action']=='approve':
   v=c.execute('SELECT * FROM users WHERE id=? AND admin=0 AND banned=0',(d['id'],)).fetchone()
   if not v:abort(400)
   now=time.time();expiry=max(now,v['expires'])+30*86400
   c.execute('UPDATE users SET approved=1,expires=? WHERE id=?',(expiry,v['id']))
   c.execute('INSERT INTO payments(id,amount,paid_at,expires) VALUES(?,?,?,?)',(v['id'],5000,now,expiry))
  elif d['action']=='reject':c.execute('UPDATE users SET approved=0,room=NULL WHERE id=? AND admin=0',(d['id'],))
  elif d['action']=='mute':c.execute('UPDATE users SET muted=1-muted WHERE id=? AND admin=0',(d['id'],))
  else:abort(400)
 return {'ok':True}
if __name__=='__main__':app.run(host='0.0.0.0',port=int(os.getenv('PORT','8000')))
