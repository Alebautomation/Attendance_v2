process.env.TZ=process.env.TZ||'Asia/Kolkata';
const express=require('express'),bcrypt=require('bcryptjs'),jwt=require('jsonwebtoken'),PDF=require('pdfkit'),XL=require('exceljs'),mail=require('nodemailer'),cron=require('node-cron'),path=require('path'),fs=require('fs');
const {DatabaseSync}=require('node:sqlite');
const E=process.env,SECRET=E.JWT_SECRET||'change-me-in-production',DBF=E.DB_FILE||'data.db',DB=new DatabaseSync(DBF);
DB.exec(`PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,username TEXT UNIQUE,pass_hash TEXT,role TEXT,active INTEGER DEFAULT 1,created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS employees(id INTEGER PRIMARY KEY,user_id INTEGER REFERENCES users(id),emp_code TEXT UNIQUE,name TEXT,designation TEXT,joining_date TEXT,phone TEXT,created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS sites(id INTEGER PRIMARY KEY,name TEXT,customer TEXT,project TEXT,location TEXT,start_date TEXT,end_date TEXT,status TEXT DEFAULT 'Active');
CREATE TABLE IF NOT EXISTS assignments(employee_id INTEGER,site_id INTEGER,PRIMARY KEY(employee_id,site_id));
CREATE TABLE IF NOT EXISTS attendance(id INTEGER PRIMARY KEY,employee_id INTEGER,date TEXT,site_id INTEGER,status TEXT,check_in TEXT,check_out TEXT,hours REAL DEFAULT 0,address TEXT,remarks TEXT,UNIQUE(employee_id,date));
CREATE TABLE IF NOT EXISTS reports(id INTEGER PRIMARY KEY,employee_id INTEGER,site_id INTEGER,date TEXT,customer TEXT,location TEXT,start_time TEXT,end_time TEXT,next_plan TEXT,remarks TEXT,created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS activities(id INTEGER PRIMARY KEY,report_id INTEGER REFERENCES reports(id) ON DELETE CASCADE,description TEXT,completed TEXT,pending TEXT,issues TEXT);
CREATE TABLE IF NOT EXISTS monthly_reports(employee_id INTEGER,ym TEXT,approved INTEGER DEFAULT 0,PRIMARY KEY(employee_id,ym));
CREATE TABLE IF NOT EXISTS email_logs(id INTEGER PRIMARY KEY,employee_id INTEGER,ym TEXT,to_addr TEXT,status TEXT,error TEXT,created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS audit_logs(id INTEGER PRIMARY KEY,actor TEXT,action TEXT,created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY,v TEXT);`);
try{DB.exec('ALTER TABLE employees ADD COLUMN joining_date TEXT')}catch(e){}
try{DB.exec('ALTER TABLE email_logs ADD COLUMN report_id INTEGER')}catch(e){}
const N=a=>a.map(x=>x===undefined?null:x),q=(s,...a)=>DB.prepare(s).all(...N(a)),g=(s,...a)=>DB.prepare(s).get(...N(a)),r=(s,...a)=>DB.prepare(s).run(...N(a));
const nid=(t,c,...refs)=>{let m=g(`SELECT COALESCE(MAX(${c}),0) m FROM ${t}`).m;for(const [t2,c2] of refs)m=Math.max(m,g(`SELECT COALESCE(MAX(${c2}),0) m FROM ${t2}`).m);return m+1};
const aud=(w,a)=>r('INSERT INTO audit_logs(actor,action) VALUES(?,?)',w,a);
const pad=n=>String(n).padStart(2,'0'),D=()=>{const d=new Date();return d.getFullYear()+'-'+pad(d.getMonth()+1)+'-'+pad(d.getDate())},T=()=>{const d=new Date();return pad(d.getHours())+':'+pad(d.getMinutes())};
const mn=t=>{const p=t.split(':');return +p[0]*60+ +p[1]},hrs=(a,b)=>a&&b?Math.max(0,Math.round((mn(b)-mn(a))/60*100)/100):0;
const set=(k,d='')=>(g('SELECT v FROM settings WHERE k=?',k)||{v:d}).v,MN=['January','February','March','April','May','June','July','August','September','October','November','December'];
const app=express();app.use(express.json());app.use(express.static(path.join(__dirname,'public')));
const auth=role=>(req,res,next)=>{try{req.u=jwt.verify((req.headers.authorization||'').slice(7),SECRET)}catch(e){return res.status(401).json({error:'Login required'})}
 const ac=g('SELECT active FROM users WHERE id=?',req.u.id);if(!ac||!ac.active)return res.status(401).json({error:'Login required'});
 if(role&&req.u.role!==role)return res.status(403).json({error:'Not allowed'});next()};
const wrap=f=>(req,res)=>{try{res.json(f(req,res)||{ok:1})}catch(e){res.status(400).json({error:e.message})}};
const bad=m=>{throw Error(m)};
const eidOf=req=>req.u.role==='admin'?+req.query.employee_id||null:req.u.eid;
// auth
app.post('/api/login',wrap(req=>{const u=g('SELECT * FROM users WHERE username=?',req.body.username);
 if(!u||!u.active||!bcrypt.compareSync(req.body.password||'',u.pass_hash))bad('Invalid login or inactive account');
 const e=g('SELECT * FROM employees WHERE user_id=?',u.id)||{};
 return {token:jwt.sign({id:u.id,role:u.role,eid:e.id||null,name:e.name||'Admin'},SECRET,{expiresIn:'12h'}),role:u.role,name:e.name||'Admin',emp_code:e.emp_code||'',designation:e.designation||''}}));
// employees
app.get('/api/employees',auth('admin'),wrap(()=>q('SELECT e.*,u.username,u.active,(SELECT group_concat(site_id) FROM assignments WHERE employee_id=e.id) sites FROM employees e JOIN users u ON u.id=e.user_id ORDER BY e.emp_code')));
app.post('/api/employees',auth('admin'),wrap(req=>{const b=req.body;if(!b.emp_code||!b.name||!b.username||!b.joining_date||(b.password||'').length<6)bad('Employee ID, name, joining date, username and password (6+ chars) are required');
 try{DB.exec('BEGIN');const u=r('INSERT INTO users(username,pass_hash,role) VALUES(?,?,?)',b.username,bcrypt.hashSync(b.password,10),'employee');
 r('INSERT INTO employees(id,user_id,emp_code,name,designation,joining_date,phone) VALUES(?,?,?,?,?,?,?)',nid('employees','id',['attendance','employee_id'],['reports','employee_id'],['assignments','employee_id'],['email_logs','employee_id'],['monthly_reports','employee_id']),u.lastInsertRowid,b.emp_code,b.name,b.designation,b.joining_date,b.phone);DB.exec('COMMIT')}catch(e){try{DB.exec('ROLLBACK')}catch(x){}bad('Username or Employee ID already exists')}aud(req.u.name,'Created employee '+b.emp_code)}));
app.put('/api/employees/:id',auth('admin'),wrap(req=>{const b=req.body,e=g('SELECT * FROM employees WHERE id=?',req.params.id);
 if(b.name!==undefined)r('UPDATE employees SET name=?,designation=?,joining_date=coalesce(?,joining_date),phone=? WHERE id=?',b.name,b.designation,b.joining_date||null,b.phone,e.id);
 if(b.active!==undefined)r('UPDATE users SET active=? WHERE id=?',b.active?1:0,e.user_id);
 if(b.password){if(b.password.length<6)bad('Password needs 6+ characters');r('UPDATE users SET pass_hash=? WHERE id=?',bcrypt.hashSync(b.password,10),e.user_id)}
 aud(req.u.name,'Updated employee '+e.emp_code+(b.password?' (password reset)':''))}));
app.delete('/api/employees/:id',auth('admin'),wrap(req=>{const e=g('SELECT * FROM employees WHERE id=?',req.params.id);r('DELETE FROM assignments WHERE employee_id=?',e.id);r('DELETE FROM employees WHERE id=?',e.id);r('DELETE FROM users WHERE id=?',e.user_id);aud(req.u.name,'Removed employee '+e.emp_code)}));
app.post('/api/employees/:id/clear',auth('admin'),wrap(req=>{const e=g('SELECT * FROM employees WHERE id=?',req.params.id);if(!e)bad('Employee not found');
 for(const x of q('SELECT id FROM reports WHERE employee_id=?',e.id))r('DELETE FROM activities WHERE report_id=?',x.id);
 r('DELETE FROM reports WHERE employee_id=?',e.id);r('DELETE FROM attendance WHERE employee_id=?',e.id);r('DELETE FROM email_logs WHERE employee_id=?',e.id);r('DELETE FROM monthly_reports WHERE employee_id=?',e.id);aud(req.u.name,'Cleared all records of '+e.emp_code)}));
app.post('/api/assign',auth('admin'),wrap(req=>{const b=req.body;b.on?r('INSERT OR IGNORE INTO assignments VALUES(?,?)',b.employee_id,b.site_id):r('DELETE FROM assignments WHERE employee_id=? AND site_id=?',b.employee_id,b.site_id);aud(req.u.name,'Site assignment changed')}));
// sites
app.get('/api/sites',auth('admin'),wrap(()=>q('SELECT s.*,(SELECT count(*) FROM assignments WHERE site_id=s.id) staff FROM sites s ORDER BY s.name')));
app.get('/api/my/sites',auth('employee'),wrap(req=>q("SELECT s.* FROM sites s WHERE s.status='Active' AND (NOT EXISTS(SELECT 1 FROM assignments WHERE employee_id=?) OR EXISTS(SELECT 1 FROM assignments WHERE employee_id=? AND site_id=s.id))",req.u.eid,req.u.eid)));
app.post('/api/sites',auth('admin'),wrap(req=>{const b=req.body;if(!b.name)bad('Site name required');r('INSERT INTO sites(id,name,customer,location) VALUES(?,?,?,?)',nid('sites','id',['attendance','site_id'],['reports','site_id'],['assignments','site_id']),b.name,b.customer,b.location);aud(req.u.name,'Site added '+b.name)}));
app.put('/api/sites/:id',auth('admin'),wrap(req=>{const b=req.body;r('UPDATE sites SET name=coalesce(?,name),customer=coalesce(?,customer),project=coalesce(?,project),location=coalesce(?,location),status=coalesce(?,status),end_date=coalesce(?,end_date) WHERE id=?',b.name,b.customer,b.project,b.location,b.status,b.end_date,req.params.id);aud(req.u.name,'Site updated #'+req.params.id)}));
app.delete('/api/sites/:id',auth('admin'),wrap(req=>{r('DELETE FROM assignments WHERE site_id=?',req.params.id);r('DELETE FROM sites WHERE id=?',req.params.id);aud(req.u.name,'Site removed #'+req.params.id)}));
// attendance
const mine=(req,s)=>req.u.eid&&g("SELECT 1 FROM sites s WHERE s.id=? AND s.status='Active' AND (NOT EXISTS(SELECT 1 FROM assignments WHERE employee_id=?) OR EXISTS(SELECT 1 FROM assignments WHERE employee_id=? AND site_id=s.id))",s,req.u.eid,req.u.eid);
app.post('/api/checkin',auth('employee'),wrap(req=>{const b=req.body,d=D(),st=b.status||'Present',work=st==='Present'||st==='Half Day';
 if(!['Present','Half Day','Leave'].includes(st))bad('Weekly Off, Comp Off and Holiday are marked by the employer');
 if(g('SELECT 1 FROM attendance WHERE employee_id=? AND date=?',req.u.eid,d))bad('Attendance already marked today');
 if(work&&!mine(req,b.site_id))bad('Select a site assigned to you');
 r('INSERT INTO attendance(employee_id,date,site_id,status,check_in,address,remarks) VALUES(?,?,?,?,?,?,?)',req.u.eid,d,work?b.site_id:null,st,work?T():null,b.address,b.remarks)}));
app.post('/api/checkout',auth('employee'),wrap(req=>{const a=g('SELECT * FROM attendance WHERE employee_id=? AND date=?',req.u.eid,D());
 if(!a||!a.check_in)bad('Check in first');if(a.check_out)bad('Already checked out');const t=T();r('UPDATE attendance SET check_out=?,hours=? WHERE id=?',t,hrs(a.check_in,t),a.id)}));
app.post('/api/attendance/manual',auth('admin'),wrap(req=>{const b=req.body;if(!b.employee_id||!b.date)bad('Select employee and date');if(!['Present','Half Day','Leave','Weekly Off','Comp Off','Holiday','Absent'].includes(b.status))bad('Invalid status');
 const ci=b.check_in||null,co=b.check_out||null,sid=b.site_id||null,a=g('SELECT * FROM attendance WHERE employee_id=? AND date=?',b.employee_id,b.date),x=g('SELECT emp_code FROM employees WHERE id=?',b.employee_id);
 if(a)r('UPDATE attendance SET status=?,site_id=?,check_in=?,check_out=?,hours=?,remarks=? WHERE id=?',b.status,sid,ci,co,hrs(ci,co),b.remarks,a.id);else r('INSERT INTO attendance(employee_id,date,site_id,status,check_in,check_out,hours,remarks) VALUES(?,?,?,?,?,?,?,?)',b.employee_id,b.date,sid,b.status,ci,co,hrs(ci,co),b.remarks);
 aud(req.u.name,`Employer set ${x.emp_code} ${b.date} = ${b.status}`)}));
app.get('/api/attendance',auth(),wrap(req=>q("SELECT a.*,e.name,e.emp_code,s.name site FROM attendance a JOIN employees e ON e.id=a.employee_id LEFT JOIN sites s ON s.id=a.site_id WHERE a.date LIKE ? AND (? IS NULL OR a.employee_id=?) ORDER BY a.date DESC,e.name",(req.query.date||((req.query.ym||D().slice(0,7))+'-%')),eidOf(req),eidOf(req))));
app.put('/api/attendance/:id',auth('admin'),wrap(req=>{const b=req.body,a=g('SELECT * FROM attendance WHERE id=?',req.params.id),ci=b.check_in||a.check_in,co=b.check_out||a.check_out;
 r('UPDATE attendance SET status=?,check_in=?,check_out=?,hours=?,remarks=? WHERE id=?',b.status||a.status,ci,co,hrs(ci,co),b.remarks??a.remarks,a.id);aud(req.u.name,`Corrected attendance #${a.id} (${a.date}): ${a.status}/${a.check_in}/${a.check_out} -> ${b.status||a.status}/${ci}/${co}`)}));
// work reports
app.post('/api/reports',auth('employee'),async(req,res)=>{try{const b=req.body,s=g('SELECT * FROM sites WHERE id=?',b.site_id);if(!s||!mine(req,b.site_id))bad('Select a site assigned to you');
 const acts=(b.activities||[]).filter(a=>a.description);if(!acts.length)bad('Add at least one work activity');
 const sg=(st,en,ac)=>[st||'',en||'',JSON.stringify(ac.map(a=>[a.description||'',a.completed||'',a.pending||'',a.issues||'']))].join('|'),mySig=sg(b.start,b.end,acts);
 for(const o of q('SELECT * FROM reports WHERE employee_id=? AND site_id=? AND date=?',req.u.eid,s.id,D()))if(sg(o.start_time,o.end_time,q('SELECT * FROM activities WHERE report_id=? ORDER BY id',o.id))===mySig)return res.json({ok:1,duplicate:1});
 const x=r('INSERT INTO reports(employee_id,site_id,date,customer,location,start_time,end_time,next_plan,remarks) VALUES(?,?,?,?,?,?,?,?,?)',req.u.eid,s.id,D(),s.customer,s.location,b.start,b.end,b.next_plan,b.remarks);
 acts.forEach(a=>r('INSERT INTO activities(report_id,description,completed,pending,issues) VALUES(?,?,?,?,?)',x.lastInsertRowid,a.description,a.completed,a.pending,a.issues));
 res.json({ok:1})}catch(e){res.status(400).json({error:e.message})}});
app.post('/api/reports/send-day',auth(),async(req,res)=>{try{const b=req.body||{},d=/^\d{4}-\d{2}-\d{2}$/.test(b.date||'')?b.date:D(),eid=req.u.role==='admin'?(+b.employee_id||null):req.u.eid;res.json(await mailDay(d,eid))}catch(e){res.status(400).json({error:e.message})}});
app.post('/api/reports/:id/send',auth(),async(req,res)=>{try{const x=g('SELECT employee_id FROM reports WHERE id=?',req.params.id);if(!x||(req.u.role!=='admin'&&x.employee_id!==req.u.eid))bad('Not allowed');res.json(await mailDaily(+req.params.id))}catch(e){res.status(400).json({error:e.message})}});
app.get('/api/reports',auth(),wrap(req=>{const R=q("SELECT r.*,s.name site,e.name,e.emp_code,(SELECT status FROM email_logs WHERE report_id=r.id ORDER BY id DESC LIMIT 1) mail_status FROM reports r JOIN sites s ON s.id=r.site_id JOIN employees e ON e.id=r.employee_id WHERE r.date LIKE ? AND (? IS NULL OR r.employee_id=?) ORDER BY r.date DESC",(req.query.date||((req.query.ym||D().slice(0,7))+'-%')),eidOf(req),eidOf(req));R.forEach(x=>x.acts=q('SELECT * FROM activities WHERE report_id=?',x.id));return R}));
// dashboard
app.get('/api/dashboard',auth('admin'),wrap(()=>{const d=D(),ym=d.slice(0,7),c=(s,...a)=>g(s,...a).n;
 return {total:c('SELECT count(*) n FROM employees'),active:c('SELECT count(*) n FROM users WHERE role=\'employee\' AND active=1'),
 present:c("SELECT count(*) n FROM attendance WHERE date=? AND status IN ('Present','Half Day')",d),leave:c("SELECT count(*) n FROM attendance WHERE date=? AND status='Leave'",d),
 sitesToday:c("SELECT count(DISTINCT site_id) n FROM attendance WHERE date=? AND site_id IS NOT NULL",d),reportsToday:c('SELECT count(DISTINCT employee_id) n FROM reports WHERE date=?',d),
 pending:c("SELECT count(*) n FROM attendance a WHERE date=? AND status IN ('Present','Half Day') AND NOT EXISTS(SELECT 1 FROM reports r WHERE r.employee_id=a.employee_id AND r.date=a.date)",d),
 alloc:q('SELECT s.name,count(a.employee_id) n FROM sites s LEFT JOIN assignments a ON a.site_id=s.id GROUP BY s.id'),
 month:q('SELECT status,count(*) n FROM attendance WHERE date LIKE ? GROUP BY status',ym+'-%'),
 mailed:q('SELECT status,count(*) n FROM (SELECT status FROM email_logs WHERE ym=? GROUP BY employee_id HAVING max(id)) GROUP BY status',ym)}}));
// monthly report
function mdata(eid,ym){const e=g('SELECT * FROM employees WHERE id=?',eid),A=q('SELECT a.*,s.name site FROM attendance a LEFT JOIN sites s ON s.id=a.site_id WHERE employee_id=? AND date LIKE ? ORDER BY date',eid,ym+'-%'),
 R=q('SELECT r.*,s.name site FROM reports r JOIN sites s ON s.id=r.site_id WHERE employee_id=? AND date LIKE ? ORDER BY date',eid,ym+'-%');R.forEach(x=>x.acts=q('SELECT * FROM activities WHERE report_id=?',x.id));
 const c=s=>A.filter(a=>a.status===s).length,by={};R.forEach(x=>by[x.site]=(by[x.site]||0)+1);
 return {e,A,R,by,sum:{days:c('Present')+c('Half Day'),present:c('Present'),half:c('Half Day'),leave:c('Leave'),off:c('Weekly Off'),holiday:c('Holiday'),comp:c('Comp Off'),absent:c('Absent'),hours:Math.round(A.reduce((s,a)=>s+(a.hours||0),0)*10)/10}}}
function pdf(m,ym){return new Promise(ok=>{const d=new PDF({margin:40,size:'A4',bufferPages:true}),b=[];d.on('data',x=>b.push(x));d.on('end',()=>ok(Buffer.concat(b)));
 const lg=path.join(__dirname,'public/logo.png'),H=t=>d.moveDown(.8).font('Helvetica-Bold').fontSize(12).fillColor('#0b3d91').text(t,40).font('Helvetica').fontSize(10).fillColor('#222'),P=t=>d.text(t,40);
 if(fs.existsSync(lg))d.image(lg,40,30,{height:45});d.font('Helvetica-Bold').fontSize(16).fillColor('#0b3d91').text(set('company','Aleb Automation Private Limited'),130,42);d.rect(40,85,515,2).fill('#0b3d91');
 d.y=100;d.fillColor('#222').font('Helvetica-Bold').fontSize(14).text('Monthly Work Report - '+MN[+ym.slice(5)-1]+' '+ym.slice(0,4),40);d.font('Helvetica').fontSize(10).moveDown(.5);
 P('Employee: '+m.e.name+'   |   Employee ID: '+m.e.emp_code+'   |   Designation: '+(m.e.designation||'-')+'   |   Joined: '+(m.e.joining_date||'-'));
 H('Attendance Summary');const s=m.sum;P(`Total working days: ${s.days}   Present: ${s.present}   Half days: ${s.half}   Leave: ${s.leave}   Weekly off: ${s.off}   Holidays: ${s.holiday}   Comp off: ${s.comp}   Absent: ${s.absent}`);P('Total working hours: '+s.hours);
 H('Site-wise Work Summary');Object.keys(m.by).length?Object.keys(m.by).forEach(k=>P(k+': '+m.by[k]+' report(s)')):P('No reports submitted');
 H('Date-wise Work Activities');m.R.forEach(x=>{d.moveDown(.4).font('Helvetica-Bold').text(x.date+' - '+x.site+' ('+(x.customer||'-')+', '+(x.location||'-')+') '+(x.start_time||'')+'-'+(x.end_time||''),40).font('Helvetica');
  x.acts.forEach(a=>{P(' * '+a.description);if(a.completed)P('     Completed: '+a.completed);if(a.pending)P('     Pending: '+a.pending);if(a.issues)P('     Troubleshooting: '+a.issues)});if(x.next_plan)P('   Next day plan: '+x.next_plan)});
 d.moveDown(2).font('Helvetica-Bold').fontSize(10).fillColor('#0b3d91').text('This is an auto-generated report. No signature is required.',40,undefined,{align:'center',width:515});
 const rg=d.bufferedPageRange();for(let i=0;i<rg.count;i++){d.switchToPage(i);d.page.margins.bottom=0;d.font('Helvetica').fontSize(8).fillColor('#666').text('Auto-generated by Aleb Employee 360 on '+D()+' '+T()+'  |  Page '+(i+1)+' of '+rg.count,40,d.page.height-30,{width:515,align:'center',lineBreak:false})}
 d.end()})}
async function xlsx(m,ym){const w=new XL.Workbook(),s=w.addWorksheet('Summary');s.addRows([['Employee',m.e.name],['Employee ID',m.e.emp_code],['Designation',m.e.designation],['Month',ym],...Object.entries(m.sum),[],['Note','This is an auto-generated report. No signature is required.']]);
 const a=w.addWorksheet('Attendance');a.addRow(['Date','Site','Status','Check-in','Check-out','Hours','Remarks']);m.A.forEach(x=>a.addRow([x.date,x.site,x.status,x.check_in,x.check_out,x.hours,x.remarks]));
 const k=w.addWorksheet('Work');k.addRow(['Date','Site','Customer','Activity','Completed','Pending','Issues','Next plan']);m.R.forEach(x=>x.acts.forEach(y=>k.addRow([x.date,x.site,x.customer,y.description,y.completed,y.pending,y.issues,x.next_plan])));
 [s,a,k].forEach(t=>t.getRow(1).font={bold:true});return w.xlsx.writeBuffer()}
app.get('/api/monthly/:eid/:ym/:fmt',auth('admin'),async(req,res)=>{try{const m=mdata(req.params.eid,req.params.ym);
 if(req.params.fmt==='pdf')res.type('pdf').send(await pdf(m,req.params.ym));else res.type('xlsx').send(Buffer.from(await xlsx(m,req.params.ym)))}catch(e){res.status(400).json({error:e.message})}});
const cl=x=>String(x||'').trim().replace(/^["']|["']$/g,'');
const mailErr=e=>{const m=String(e&&e.message||e);if(/535|Invalid login|BadCredentials|Username and Password/i.test(m))return 'Gmail rejected the login. Use a 16-letter Google App Password (not your normal password) from the same Google account as SMTP_USER.';if(/ECONNREFUSED|ETIMEDOUT|ENOTFOUND|EAI_AGAIN|ESOCKET|timeout/i.test(m))return 'Cannot reach the mail server. Check SMTP_HOST, SMTP_PORT and the internet connection.';return m};
const transport=()=>{if(!E.SMTP_HOST)throw Error('SMTP is not configured on the server');return mail.createTransport({host:cl(E.SMTP_HOST),port:+(cl(E.SMTP_PORT)||587),secure:cl(E.SMTP_PORT)==='465',connectionTimeout:10000,greetingTimeout:10000,socketTimeout:20000,auth:{user:cl(E.SMTP_USER),pass:cl(E.SMTP_PASS).replace(/\s+/g,'')}})};
const LOGO64=(()=>{try{return 'data:image/png;base64,'+fs.readFileSync(path.join(__dirname,'public/logo.png')).toString('base64')}catch(e){return ''}})();
const hx=s=>String(s==null?'':s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
function htmlReport(m,ym){const s=m.sum;return `<html><head><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><style>body{font:13px Arial;margin:14px;color:#222}h1{color:#0b3d91;font-size:18px;margin:0}h2{color:#0b3d91;font-size:15px;border-bottom:2px solid #0b3d91;padding-bottom:3px;margin-top:18px}table{border-collapse:collapse;width:100%}td,th{border:1px solid #ccc;padding:4px;text-align:left;vertical-align:top}.h{display:flex;align-items:center;gap:10px;border-bottom:3px solid #0b3d91;padding-bottom:8px}.sc{overflow-x:auto}</style></head><body><div class=h>${LOGO64?`<img src="${LOGO64}" height=40>`:''}<h1>${hx(set('company','Aleb Automation Private Limited'))}</h1></div><h2>Monthly Work Report - ${MN[+ym.slice(5)-1]} ${ym.slice(0,4)}</h2><p><b>Employee:</b> ${hx(m.e.name)} &nbsp; <b>ID:</b> ${hx(m.e.emp_code)}<br><b>Designation:</b> ${hx(m.e.designation)} &nbsp; <b>Joining date:</b> ${hx(m.e.joining_date||'-')}</p>
<h2>Attendance Summary</h2><div class=sc><table><tr><th>Working days</th><th>Present</th><th>Half</th><th>Leave</th><th>Weekly off</th><th>Comp off</th><th>Holiday</th><th>Absent</th><th>Hours</th></tr><tr><td>${s.days}</td><td>${s.present}</td><td>${s.half}</td><td>${s.leave}</td><td>${s.off}</td><td>${s.comp}</td><td>${s.holiday}</td><td>${s.absent}</td><td>${s.hours}</td></tr></table></div>
<h2>Site-wise Summary</h2><table>${Object.keys(m.by).map(k=>`<tr><td>${hx(k)}</td><td>${m.by[k]} report(s)</td></tr>`).join('')||'<tr><td>No reports</td></tr>'}</table>
<h2>Date-wise Work Activities</h2><div class=sc><table><tr><th>Date</th><th>Site</th><th>Activity</th><th>Completed</th><th>Pending</th><th>Issues</th></tr>${m.R.map(x=>x.acts.map(a=>`<tr><td>${x.date}</td><td>${hx(x.site)}</td><td>${hx(a.description)}</td><td>${hx(a.completed)}</td><td>${hx(a.pending)}</td><td>${hx(a.issues)}</td></tr>`).join('')).join('')}</table></div><p style="margin-top:22px;border-top:1px solid #999;padding-top:6px;text-align:center;color:#555;font-size:12px"><b>This is an auto-generated report. No signature is required.</b></p></body></html>`}
async function mailDaily(rid){const x=g('SELECT r.*,s.name site,e.name,e.emp_code FROM reports r JOIN sites s ON s.id=r.site_id JOIN employees e ON e.id=r.employee_id WHERE r.id=?',rid),A=q('SELECT * FROM activities WHERE report_id=?',rid),to=set('office_email'),cc=set('cc_email');let st='Sent',err=null;
 try{if(!to)throw Error('Official office email is not set (Admin > Settings)');const tr=transport();
  await tr.sendMail({from:cl(E.SMTP_FROM)||cl(E.SMTP_USER),to,cc:cc||undefined,subject:`Daily Work Update – ${x.name} – ${x.date}`,
   text:`Employee: ${x.name} (${x.emp_code})\nDate: ${x.date}\nSite: ${x.site} (${x.customer||'-'}, ${x.location||'-'})\nWork time: ${x.start_time||'-'} to ${x.end_time||'-'}\n\n`+A.map((a,i)=>`${i+1}. ${a.description}\n   Completed: ${a.completed||'-'}\n   Pending: ${a.pending||'-'}\n   Issues / troubleshooting: ${a.issues||'-'}`).join('\n')+`\n\nNext day plan: ${x.next_plan||'-'}\nRemarks: ${x.remarks||'-'}`})}catch(e){st='Failed';err=mailErr(e)}
 r('INSERT INTO email_logs(employee_id,ym,to_addr,status,error,report_id) VALUES(?,?,?,?,?,?)',x.employee_id,x.date,to,st,err,rid);return {email:st,email_error:err}}
async function mailDay(date,eid){const R=q('SELECT r.*,s.name site,e.name,e.emp_code FROM reports r JOIN sites s ON s.id=r.site_id JOIN employees e ON e.id=r.employee_id WHERE r.date=?'+(eid?' AND r.employee_id=?':'')+' ORDER BY e.emp_code,r.id',...(eid?[date,eid]:[date]));
 if(!R.length)throw Error('No work updates for this date');const to=set('office_email'),cc=set('cc_email');let st='Sent',err=null;
 try{if(!to)throw Error('Official office email is not set (Admin > Settings)');const tr=transport();
  const body=R.map(x=>`${x.name} (${x.emp_code})\nSite: ${x.site} | ${x.start_time||'-'} to ${x.end_time||'-'}\n`+q('SELECT * FROM activities WHERE report_id=? ORDER BY id',x.id).map((a,i)=>` ${i+1}. ${a.description}\n    Completed: ${a.completed||'-'}\n    Pending: ${a.pending||'-'}\n    Issues / troubleshooting: ${a.issues||'-'}`).join('\n')+`\nNext day plan: ${x.next_plan||'-'}\nRemarks: ${x.remarks||'-'}`).join('\n\n----------------------------------------\n\n');
  await tr.sendMail({from:cl(E.SMTP_FROM)||cl(E.SMTP_USER),to,cc:cc||undefined,subject:`Daily Work Updates – ${eid?R[0].name+' – ':''}${date}`,text:`Date: ${date}\n\n`+body})}catch(e){st='Failed';err=mailErr(e)}
 for(const x of R)r('INSERT INTO email_logs(employee_id,ym,to_addr,status,error,report_id) VALUES(?,?,?,?,?,?)',x.employee_id,date,to,st,err,x.id);return {email:st,email_error:err,count:R.length}}
async function send(eid,ym,who){const m=mdata(eid,ym),to=set('office_email'),cc=set('cc_email');let st='Sent',err=null;
 try{if(!to)throw Error('Official office email is not set (Admin > Settings)');const tr=transport(),s=m.sum;
  await tr.sendMail({from:cl(E.SMTP_FROM)||cl(E.SMTP_USER),to,cc:cc||undefined,subject:`Monthly Work Report – ${m.e.name} – ${MN[+ym.slice(5)-1]} – ${ym.slice(0,4)}`,
   text:`Employee: ${m.e.name} (${m.e.emp_code}), ${m.e.designation||''}\nMonth: ${ym}\nWorking days: ${s.days}, Leave: ${s.leave}, Hours: ${s.hours}\nSites: ${Object.keys(m.by).join(', ')||'-'}\n\nFull report attached (PDF and Excel).\n\nThis is an auto-generated report. No signature is required.`,
   attachments:[{filename:`Work-Report-${m.e.emp_code}-${ym}.pdf`,content:await pdf(m,ym)},{filename:`Work-Report-${m.e.emp_code}-${ym}.xlsx`,content:Buffer.from(await xlsx(m,ym))}]})}catch(e){st='Failed';err=mailErr(e)}
 r('INSERT INTO email_logs(employee_id,ym,to_addr,status,error) VALUES(?,?,?,?,?)',eid,ym,to,st,err);r('INSERT OR REPLACE INTO monthly_reports VALUES(?,?,1)',eid,ym);aud(who,`Monthly report ${m.e.emp_code} ${ym}: ${st}`);return {status:st,error:err}}
app.post('/api/monthly/:eid/:ym/send',auth('admin'),async(req,res)=>res.json(await send(req.params.eid,req.params.ym,req.u.name)));
app.get('/api/email-logs',auth('admin'),wrap(req=>q('SELECT l.*,e.name FROM email_logs l JOIN employees e ON e.id=l.employee_id WHERE ym=? ORDER BY l.id DESC',req.query.ym)));
app.get('/api/summary',auth('employee'),wrap(req=>mdata(req.u.eid,req.query.ym||D().slice(0,7)).sum));
app.get('/api/settings',auth('admin'),wrap(()=>({office_email:set('office_email'),cc_email:set('cc_email'),company:set('company','Aleb Automation Private Limited'),auto_monthly:set('auto_monthly','0')})));
app.put('/api/settings',auth('admin'),wrap(req=>{Object.keys(req.body).forEach(k=>['office_email','cc_email','company','auto_monthly'].includes(k)&&r('INSERT OR REPLACE INTO settings VALUES(?,?)',k,req.body[k]));aud(req.u.name,'Settings changed')}));
app.get('/api/audit',auth('admin'),wrap(()=>q('SELECT * FROM audit_logs ORDER BY id DESC LIMIT 50')));
app.post('/api/my/attendance',auth('employee'),wrap(req=>{const b=req.body,d=b.date||D(),ST=['Present','Half Day','Leave','Weekly Off','Comp Off','Holiday','Absent'];
 if(!/^\d{4}-\d{2}-\d{2}$/.test(d))bad('Select a valid date');if(d>D())bad('You cannot mark attendance for a future date');if(!ST.includes(b.status))bad('Select a status');
 const w=b.status==='Present'||b.status==='Half Day';if(w&&!mine(req,b.site_id))bad('Select a site for Present / Half Day');
 const a=g('SELECT * FROM attendance WHERE employee_id=? AND date=?',req.u.eid,d),sid=w?+b.site_id:null,tm=x=>x&&/^\d{2}:\d{2}$/.test(x)?x:null,ci0=w?(b.check_in!==undefined?tm(b.check_in):(a&&a.check_in)||null):null,ci=(w&&!ci0&&d===D())?T():ci0,co=w?(b.check_out!==undefined?tm(b.check_out):(a&&a.check_out)||null):null;
 if(ci&&co&&mn(co)<=mn(ci))bad('Check-out time must be after check-in time');
 if(a)r('UPDATE attendance SET status=?,site_id=?,check_in=?,check_out=?,hours=?,remarks=? WHERE id=?',b.status,sid,ci,co,hrs(ci,co),b.remarks,a.id);
 else r('INSERT INTO attendance(employee_id,date,site_id,status,check_in,check_out,hours,remarks) VALUES(?,?,?,?,?,?,?,?)',req.u.eid,d,sid,b.status,ci,co,hrs(ci,co),b.remarks);
 aud(req.u.name,`${a?'Updated':'Marked'} own attendance ${d}: ${b.status}`)}));
app.get('/api/team',auth(),wrap(()=>q('SELECT e.name,e.designation,e.joining_date FROM employees e JOIN users u ON u.id=e.user_id WHERE u.active=1 ORDER BY e.joining_date,e.name')));
app.get('/api/preview/:eid/:ym',auth(),wrap(req=>{const eid=req.params.eid==='me'?req.u.eid:+req.params.eid;if(req.u.role!=='admin'&&eid!==req.u.eid)bad('Not allowed');return {html:htmlReport(mdata(eid,req.params.ym),req.params.ym)}}));
app.post('/api/link',auth(),wrap(req=>{const b=req.body,eid=(b.eid==='me'||req.u.role!=='admin')?req.u.eid:+b.eid;if(!['pdf','xlsx'].includes(b.fmt)||!/^\d{4}-\d{2}$/.test(b.ym||''))bad('Invalid request');return {url:'/dl/'+jwt.sign({eid,ym:b.ym,fmt:b.fmt},SECRET,{expiresIn:'10m'})}}));
app.get('/dl/:t',async(req,res)=>{try{const t=jwt.verify(req.params.t,SECRET),m=mdata(t.eid,t.ym);res.setHeader('Content-Disposition',`attachment; filename="Work-Report-${m.e.emp_code}-${t.ym}.${t.fmt}"`);
 if(t.fmt==='pdf')res.type('pdf').send(await pdf(m,t.ym));else res.type('xlsx').send(Buffer.from(await xlsx(m,t.ym)))}catch(e){res.status(400).send('This link has expired. Go back to the app and try again.')}});
app.post('/api/my/monthly/send',auth('employee'),async(req,res)=>res.json(await send(req.u.eid,req.body.ym||D().slice(0,7),req.u.name)));
app.post('/api/settings/test',auth('admin'),async(req,res)=>{try{const to=set('office_email');if(!to)bad('Save the official company email first');await transport().sendMail({from:cl(E.SMTP_FROM)||cl(E.SMTP_USER),to,subject:'Aleb Employee 360 - test email',text:'Email settings are working.'});res.json({ok:1})}catch(e){res.status(400).json({error:mailErr(e)})}});
// month-end auto email and daily backup
cron.schedule('0 23 28-31 * *',async()=>{if(set('auto_monthly')!=='1')return;const t=new Date();if(new Date(t.getTime()+864e5).getDate()!==1)return;const ym=D().slice(0,7);
 for(const e of q("SELECT e.id FROM employees e JOIN users u ON u.id=e.user_id WHERE u.active=1"))await send(e.id,ym,'system')});
cron.schedule('0 2 * * *',()=>{try{fs.mkdirSync('backups',{recursive:true});fs.copyFileSync(DBF,'backups/data-'+D()+'.db');fs.readdirSync('backups').sort().slice(0,-14).forEach(f=>fs.unlinkSync('backups/'+f))}catch(e){}});
// seed
if(!g('SELECT 1 FROM users')){const h=p=>bcrypt.hashSync(p,10);r("INSERT INTO users(username,pass_hash,role) VALUES('admin',?,'admin')",h(E.ADMIN_PASSWORD||'admin123'));
 const S=[['MRF R&D Plant - PCI HMI','MRF Ltd','PCI Cavity Monitoring','Chennai'],['Apollo Tyres - OCR','Apollo Tyres Ltd','PLC Logix Documentation','Oragadam'],['Sample Customer Site','Sample Industries','Line Automation','Chennai']].map(s=>r('INSERT INTO sites(name,customer,project,location,start_date) VALUES(?,?,?,?,?)',...s,D().slice(0,8)+'01').lastInsertRowid);
 [['ALEB001','Arun Kumar','PLC Programmer','arun'],['ALEB002','Karthik R','Automation Engineer','karthik'],['ALEB003','Suresh M','Service Engineer','suresh']].forEach((p,i)=>{
  const u=r("INSERT INTO users(username,pass_hash,role) VALUES(?,?,'employee')",p[3],h('emp12345')),e=r('INSERT INTO employees(user_id,emp_code,name,designation,joining_date) VALUES(?,?,?,?,?)',u.lastInsertRowid,p[0],p[1],p[2],['2024-06-03','2024-09-16','2025-01-06'][i]).lastInsertRowid;
  S.slice(0,i===2?3:2).forEach(s=>r('INSERT INTO assignments VALUES(?,?)',e,s));
  for(let k=1;k<=6;k++){const dt=new Date(Date.now()-k*864e5),ds=dt.getFullYear()+'-'+pad(dt.getMonth()+1)+'-'+pad(dt.getDate()),s=S[(i+k)%2];
   r("INSERT INTO attendance(employee_id,date,site_id,status,check_in,check_out,hours) VALUES(?,?,?,?,?,?,?)",e,ds,s,k===3?'Half Day':'Present','08:30',k===3?'13:00':'18:00',k===3?4.5:9.5);
   const x=r('INSERT INTO reports(employee_id,site_id,date,customer,location,start_time,end_time,next_plan) VALUES(?,?,?,?,?,?,?,?)',e,s,ds,'Sample customer','Chennai','08:30','18:00','Continue commissioning');
   r('INSERT INTO activities(report_id,description,completed,pending,issues) VALUES(?,?,?,?,?)',x.lastInsertRowid,'PLC logic testing and HMI screen updates','Screens 1-4 tested','Screens 5-6','Communication fault on EtherNet/IP resolved')}});
 console.log('Seeded sample data: admin/admin123, arun|karthik|suresh / emp12345')}
(function cleanSeed(){try{let n=0;const sample=q("SELECT id FROM employees WHERE emp_code IN ('ALEB001','ALEB002','ALEB003')").map(x=>x.id);
 for(const o of q("SELECT * FROM reports WHERE customer='Sample customer' AND next_plan='Continue commissioning'")){if(sample.includes(o.employee_id))continue;const ac=q('SELECT * FROM activities WHERE report_id=?',o.id);
  if(ac.length===1&&ac[0].description==='PLC logic testing and HMI screen updates'&&ac[0].completed==='Screens 1-4 tested'){r('DELETE FROM activities WHERE report_id=?',o.id);r('DELETE FROM reports WHERE id=?',o.id);
   r("DELETE FROM attendance WHERE employee_id=? AND date=? AND remarks IS NULL AND address IS NULL AND check_in='08:30' AND check_out IN ('18:00','13:00') AND hours IN (9.5,4.5)",o.employee_id,o.date);n++}}
 if(n){aud('system','Removed '+n+' leftover sample report(s) and their sample attendance');console.log('Removed leftover sample data rows:',n)}}catch(e){console.log('cleanSeed skipped:',e.message)}})();
(function dedupe(){try{const seen={};let n=0;for(const o of q('SELECT * FROM reports ORDER BY id')){const k=[o.employee_id,o.site_id,o.date,o.start_time||'',o.end_time||'',JSON.stringify(q('SELECT description,completed,pending,issues FROM activities WHERE report_id=? ORDER BY id',o.id).map(a=>[a.description||'',a.completed||'',a.pending||'',a.issues||'']))].join('|');if(seen[k]){r('DELETE FROM activities WHERE report_id=?',o.id);r('DELETE FROM reports WHERE id=?',o.id);n++}else seen[k]=1}if(n){aud('system','Removed '+n+' duplicate work report(s)');console.log('Removed duplicate work reports:',n)}}catch(e){console.log('dedupe skipped:',e.message)}})();
app.listen(E.PORT||3000,()=>console.log('Aleb Automation app on port '+(E.PORT||3000)));
