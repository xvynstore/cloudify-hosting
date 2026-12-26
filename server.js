const express = require("express");
const session = require("express-session");
const helmet = require("helmet");
const bcrypt = require("bcryptjs");
const Database = require("better-sqlite3");
const multer = require("multer");
const AdmZip = require("adm-zip");
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");
const { spawn } = require("child_process");
require("dotenv").config();

const app = express();
const db = new Database(path.join(__dirname, "data", "cloudify.db"));
const PORT = Number(process.env.PORT || 3000);
const PROJECTS = path.join(__dirname, "data", "projects");
const TMP = path.join(__dirname, "data", "tmp");
fs.mkdirSync(PROJECTS, { recursive: true });
fs.mkdirSync(TMP, { recursive: true });

db.pragma("journal_mode = WAL");
db.exec(`
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL,
 password TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'user', created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS bots (
 id TEXT PRIMARY KEY, user_id INTEGER NOT NULL, name TEXT NOT NULL,
 status TEXT NOT NULL DEFAULT 'stopped', container_name TEXT UNIQUE,
 created_at TEXT DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(user_id) REFERENCES users(id)
);
`);

const adminName = process.env.ADMIN_USERNAME || "admin";
const adminPass = process.env.ADMIN_PASSWORD || "ChangeThisPassword123!";
if (!db.prepare("SELECT id FROM users WHERE username=?").get(adminName)) {
  db.prepare("INSERT INTO users(username,password,role) VALUES(?,?,?)")
    .run(adminName, bcrypt.hashSync(adminPass, 12), "admin");
}

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.urlencoded({ extended: false, limit: "32kb" }));
app.use(express.json({ limit: "2mb" }));
app.use(session({
 secret: process.env.SESSION_SECRET || "development-only-change-me",
 resave: false, saveUninitialized: false,
 cookie: { httpOnly: true, sameSite: "lax", secure: process.env.NODE_ENV === "production", maxAge: 8*60*60*1000 }
}));
app.use(express.static(path.join(__dirname, "public")));

function auth(req,res,next){ if(!req.session.user) return res.status(401).json({error:"Silakan login."}); next(); }
function admin(req,res,next){ if(req.session.user?.role!=="admin") return res.status(403).json({error:"Akses admin diperlukan."}); next(); }
function ownBot(req,res,next){
 const bot=db.prepare("SELECT * FROM bots WHERE id=?").get(req.params.id);
 if(!bot || (bot.user_id!==req.session.user.id && req.session.user.role!=="admin")) return res.status(404).json({error:"Hosting tidak ditemukan."});
 req.bot=bot; next();
}
function docker(args, timeout=120000) {
 return new Promise((resolve,reject)=>{
  const p=spawn("docker",args,{stdio:["ignore","pipe","pipe"]});
  let out="",err="",done=false;
  const timer=setTimeout(()=>{ if(!done){done=true;p.kill("SIGKILL");reject(new Error("Docker command timeout"));}},timeout);
  p.stdout.on("data",d=>out+=d); p.stderr.on("data",d=>err+=d);
  p.on("error",e=>{if(!done){done=true;clearTimeout(timer);reject(e)}});
  p.on("close",code=>{if(!done){done=true;clearTimeout(timer);code===0?resolve(out.trim()):reject(new Error(err.trim()||"Docker command failed"))}});
 });
}
const dockerEnabled=()=>process.env.ENABLE_DOCKER==="true";
const projectDir=id=>path.join(PROJECTS,id);
const containerName=id=>"cloudify-"+id;
function safePath(root, rel=""){
 const clean=String(rel).replace(/\\/g,"/");
 if(clean.includes("\0") || path.posix.isAbsolute(clean) || clean.split("/").some(x=>x===".." || x===".")) throw new Error("Path tidak valid.");
 const target=path.resolve(root,clean);
 if(target!==root && !target.startsWith(root+path.sep)) throw new Error("Path di luar project ditolak.");
 return target;
}
async function refreshStatus(bot){
 if(!dockerEnabled() || !bot.container_name) return bot.status;
 try {
  const out=await docker(["inspect","-f","{{.State.Status}}",bot.container_name],10000);
  const status=out==="running"?"running":(out==="exited"||out==="created"?"stopped":out);
  db.prepare("UPDATE bots SET status=? WHERE id=?").run(status,bot.id);
  return status;
 } catch { db.prepare("UPDATE bots SET status='stopped' WHERE id=?").run(bot.id); return "stopped"; }
}
const upload=multer({dest:TMP,limits:{fileSize:25*1024*1024,files:1},fileFilter:(req,file,cb)=>cb(null,/\.zip$/i.test(file.originalname))});

app.get("/api/me",(req,res)=>res.json({user:req.session.user||null}));
app.post("/api/register",(req,res)=>{
 const username=String(req.body.username||"").trim(), password=String(req.body.password||"");
 if(!/^[a-zA-Z0-9_-]{3,24}$/.test(username)||password.length<10) return res.status(400).json({error:"Username 3-24 karakter; password minimal 10 karakter."});
 try { const r=db.prepare("INSERT INTO users(username,password,role) VALUES(?,?,?)").run(username,bcrypt.hashSync(password,12),"user"); req.session.user={id:Number(r.lastInsertRowid),username,role:"user"};res.json({ok:true});}
 catch {res.status(409).json({error:"Username sudah digunakan."});}
});
app.post("/api/login",(req,res)=>{
 const u=db.prepare("SELECT * FROM users WHERE username=?").get(String(req.body.username||"").trim());
 if(!u||!bcrypt.compareSync(String(req.body.password||""),u.password))return res.status(401).json({error:"Username atau password salah."});
 req.session.user={id:u.id,username:u.username,role:u.role};res.json({ok:true});
});
app.post("/api/logout",(req,res)=>req.session.destroy(()=>res.json({ok:true})));

app.get("/api/bots",auth,async(req,res)=>{
 const rows=req.session.user.role==="admin"
  ?db.prepare("SELECT bots.*,users.username FROM bots JOIN users ON users.id=bots.user_id ORDER BY bots.created_at DESC").all()
  :db.prepare("SELECT * FROM bots WHERE user_id=? ORDER BY created_at DESC").all(req.session.user.id);
 for(const b of rows) b.status=await refreshStatus(b);
 res.json(rows);
});
app.post("/api/bots",auth,(req,res)=>{
 const name=String(req.body.name||"").trim();
 if(!/^[a-zA-Z0-9 _-]{3,32}$/.test(name))return res.status(400).json({error:"Nama hosting 3-32 karakter."});
 const id=crypto.randomBytes(5).toString("hex");
 db.prepare("INSERT INTO bots(id,user_id,name,status,container_name) VALUES(?,?,?,'stopped',?)").run(id,req.session.user.id,name,containerName(id));
 fs.mkdirSync(projectDir(id),{recursive:true});
 res.json({ok:true,id});
});
app.post("/api/bots/:id/upload",auth,ownBot,upload.single("project"),(req,res)=>{
 if(!req.file)return res.status(400).json({error:"Pilih file ZIP project."});
 const root=projectDir(req.bot.id);
 try{
  const zip=new AdmZip(req.file.path), entries=zip.getEntries();
  if(entries.length>5000)throw new Error("ZIP berisi terlalu banyak file.");
  let total=0;
  for(const e of entries){
   const n=e.entryName.replace(/\\/g,"/");
   if(n.startsWith("/")||n.split("/").some(p=>p===".."||p==="."))throw new Error("ZIP berisi path yang tidak aman.");
   total+=e.header.size||0;
   if(total>100*1024*1024)throw new Error("Ukuran hasil ekstrak melebihi 100 MB.");
  }
  const staging=root+"-staging";
  fs.rmSync(staging,{recursive:true,force:true});fs.mkdirSync(staging,{recursive:true});
  zip.extractAllTo(staging,true);
  // Flatten a single enclosing folder so index.js at its root is accepted.
  let actual=staging, items=fs.readdirSync(staging);
  if(items.length===1&&fs.statSync(path.join(staging,items[0])).isDirectory())actual=path.join(staging,items[0]);
  if(!fs.existsSync(path.join(actual,"index.js")))throw new Error("File index.js tidak ditemukan di root project.");
  fs.rmSync(root,{recursive:true,force:true});fs.renameSync(actual,root);fs.rmSync(staging,{recursive:true,force:true});
  res.json({ok:true,message:"Project berhasil diupload."});
 }catch(e){res.status(400).json({error:e.message});}
 finally{fs.rmSync(req.file.path,{force:true});}
});
app.post("/api/bots/:id/:action",auth,ownBot,async(req,res)=>{
 const action=req.params.action;
 if(!["start","stop","restart"].includes(action))return res.status(400).json({error:"Aksi tidak valid."});
 if(!dockerEnabled())return res.status(503).json({error:"Runtime Docker belum diaktifkan di server."});
 if(!fs.existsSync(path.join(projectDir(req.bot.id),"index.js")))return res.status(400).json({error:"Upload project ZIP yang memiliki index.js terlebih dahulu."});
 const name=req.bot.container_name;
 try{
  if(action==="stop"){
   try{await docker(["stop",name],30000)}catch{}
  }else{
   try{await docker(["rm","-f",name],30000)}catch{}
   await docker(["run","-d","--name",name,"--restart","unless-stopped",
    "--memory=256m","--memory-swap=256m","--cpus=0.50","--pids-limit=100",
    "--cap-drop=ALL","--security-opt=no-new-privileges",
    "-v",projectDir(req.bot.id)+":/app","-w","/app",
    "node:20-alpine","sh","-lc","if [ -f package.json ]; then npm install --omit=dev --no-audit --no-fund; fi; node index.js"],180000);
  }
  const status=action==="stop"?"stopped":"running";
  db.prepare("UPDATE bots SET status=? WHERE id=?").run(status,req.bot.id);
  res.json({ok:true,status});
 }catch(e){res.status(500).json({error:"Runtime gagal: "+e.message});}
});
app.delete("/api/bots/:id",auth,ownBot,async(req,res)=>{
 if(dockerEnabled()){try{await docker(["rm","-f",req.bot.container_name],30000)}catch{}}
 db.prepare("DELETE FROM bots WHERE id=?").run(req.bot.id);
 fs.rmSync(projectDir(req.bot.id),{recursive:true,force:true});
 res.json({ok:true});
});
app.get("/api/bots/:id/files",auth,ownBot,(req,res)=>{
 try{
  const root=projectDir(req.bot.id), target=safePath(root,req.query.path||"");
  if(!fs.existsSync(target)||!fs.statSync(target).isDirectory())return res.status(404).json({error:"Folder tidak ditemukan."});
  const items=fs.readdirSync(target,{withFileTypes:true}).map(d=>({name:d.name,type:d.isDirectory()?"dir":"file"}));
  res.json(items);
 }catch(e){res.status(400).json({error:e.message});}
});
app.get("/api/bots/:id/file",auth,ownBot,(req,res)=>{
 try{
  const target=safePath(projectDir(req.bot.id),req.query.path||"");
  if(!fs.existsSync(target)||!fs.statSync(target).isFile())return res.status(404).json({error:"File tidak ditemukan."});
  if(fs.statSync(target).size>512*1024)return res.status(413).json({error:"File terlalu besar untuk editor."});
  res.json({content:fs.readFileSync(target,"utf8")});
 }catch(e){res.status(400).json({error:e.message});}
});
app.put("/api/bots/:id/file",auth,ownBot,(req,res)=>{
 try{
  const target=safePath(projectDir(req.bot.id),req.body.path||"");
  if(!fs.existsSync(target)||!fs.statSync(target).isFile())return res.status(404).json({error:"File tidak ditemukan."});
  if(typeof req.body.content!=="string"||req.body.content.length>512*1024)return res.status(400).json({error:"Konten tidak valid atau terlalu besar."});
  fs.writeFileSync(target,req.body.content,"utf8");res.json({ok:true});
 }catch(e){res.status(400).json({error:e.message});}
});
app.get("/api/bots/:id/logs",auth,ownBot,async(req,res)=>{
 if(!dockerEnabled())return res.status(503).json({error:"Docker belum aktif."});
 try{const logs=await docker(["logs","--tail","150",req.bot.container_name],15000);res.json({logs});}
 catch(e){res.status(500).json({error:e.message});}
});
app.get("/api/bots/:id/metrics",auth,ownBot,async(req,res)=>{
 if(!dockerEnabled())return res.status(503).json({error:"Docker belum aktif."});
 try{
  const raw=await docker(["stats","--no-stream","--format","{{.CPUPerc}}|{{.MemUsage}}|{{.MemPerc}}",req.bot.container_name],15000);
  const [cpu,memory,memPercent]=raw.split("|");res.json({cpu:cpu||"0%",memory:memory||"—",memPercent:memPercent||"0%"});
 }catch{res.json({cpu:"—",memory:"—",memPercent:"—"});}
});
app.get("/api/admin/stats",auth,admin,(req,res)=>res.json({
 users:db.prepare("SELECT COUNT(*) n FROM users WHERE role='user'").get().n,
 bots:db.prepare("SELECT COUNT(*) n FROM bots").get().n,
 running:db.prepare("SELECT COUNT(*) n FROM bots WHERE status='running'").get().n
}));
app.get("/api/admin/users",auth,admin,(req,res)=>res.json(db.prepare("SELECT id,username,role,created_at FROM users ORDER BY id DESC").all()));
app.post("/api/admin/users/:id/role",auth,admin,(req,res)=>{
 const role=req.body.role==="admin"?"admin":"user";
 if(Number(req.params.id)===req.session.user.id&&role!=="admin")return res.status(400).json({error:"Tidak dapat menurunkan role akun sendiri."});
 db.prepare("UPDATE users SET role=? WHERE id=?").run(role,Number(req.params.id));res.json({ok:true});
});
app.use((err,req,res,next)=>{if(err instanceof multer.MulterError)return res.status(400).json({error:err.message});res.status(500).json({error:"Server error."});});
app.get("*",(req,res)=>res.sendFile(path.join(__dirname,"public","index.html")));
app.listen(PORT,()=>console.log(`Cloudify Hosting running on port ${PORT}`));
