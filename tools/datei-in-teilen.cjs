// Legt eine große Datei (z. B. ein Programmpaket als ZIP) verschlüsselt in mehreren Teilen im Repo ab.
// Eine Datei auf GitHub darf höchstens 100 MB groß sein; die Hauptdatei nennt die Teile und die Prüfsumme.
// Aufruf im Repo Ordner: node tools/datei-in-teilen.cjs <datei> <bereich> <name>
const fs=require("fs"),path=require("path"),crypto=require("crypto");const RC=require("../crypto.js");
const [src,ber,name]=process.argv.slice(2);const ok=/^[a-z0-9][a-z0-9\-]{1,50}$/;
if(!src||!ok.test(ber||"")||!ok.test(name||"")){console.error("Aufruf: node tools/datei-in-teilen.cjs <datei> <bereich> <name>");process.exit(1)}
const TEIL=40*1048576;
(async()=>{const root=path.join(__dirname,"..");const keys=JSON.parse(fs.readFileSync(path.join(root,"keys.json"),"utf8"));
const buf=fs.readFileSync(src),file=path.basename(src),ext=path.extname(src).toLowerCase();
const mime=ext===".zip"?"application/zip":ext===".exe"?"application/vnd.microsoft.portable-executable":"application/octet-stream";
fs.mkdirSync(path.join(root,"apps",ber),{recursive:true});const teile=[];
for(let i=0,nr=1;i<buf.length;i+=TEIL,nr++){const rel=`apps/${ber}/${name}-teil${nr}.enc.json`;
  fs.writeFileSync(path.join(root,rel),JSON.stringify(await RC.encrypt(keys,{t:new Date().toISOString(),ganz:file,nr,b64:buf.subarray(i,i+TEIL).toString("base64")})));
  const mb=fs.statSync(path.join(root,rel)).size/1048576;if(mb>90){console.error("Teil zu groß ("+mb.toFixed(1)+" MB)");process.exit(2)}teile.push(rel)}
const rel=`apps/${ber}/${name}.enc.json`;
fs.writeFileSync(path.join(root,rel),JSON.stringify(await RC.encrypt(keys,{t:new Date().toISOString(),name,file,mime,groesse:buf.length,sha256:crypto.createHash("sha256").update(buf).digest("hex"),teile})));
console.log("Abgelegt: "+rel+" mit "+teile.length+" Teilen\nLink für die Karte: https://stefanmikerevic7.github.io/rom-entwicklungsstatus/#app="+rel)})();
