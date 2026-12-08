import { put, list, get } from '@vercel/blob';
import { createHash, timingSafeEqual, randomUUID } from 'node:crypto';

const PREFIX='website-guides/';
const MAX_BYTES=3*1024*1024;
const TYPES={pdf:'application/pdf',doc:'application/msword',docx:'application/vnd.openxmlformats-officedocument.wordprocessingml.document'};
const UUID=/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i;
const USER='manager';
const HASH='1d1abc7225d378e7ebaa03792c3a3e4cd7cf479857ed225f049f3863f909f1c1';
function authorized(req){
 const auth=String(req.headers.authorization||'');
 if(!auth.startsWith('Basic '))return false;
 const decoded=Buffer.from(auth.slice(6),'base64').toString('utf8');
 const i=decoded.indexOf(':');
 if(i<0||decoded.slice(0,i)!==USER)return false;
 return timingSafeEqual(createHash('sha256').update(decoded.slice(i+1)).digest(),Buffer.from(HASH,'hex'));
}
function invalid(message){const e=new Error(message);e.status=400;throw e;}
function parseUpload(body){
 if(!body||typeof body!=='object'||Array.isArray(body))invalid('Invalid guide upload.');
 const title=typeof body.title==='string'?body.title.trim():'';
 const description=typeof body.description==='string'?body.description.trim():'';
 const filename=typeof body.filename==='string'?body.filename:'';
 const ext=filename.split('.').pop().toLowerCase();
 if(!title||title.length>100)invalid('Enter a guide name of up to 100 characters.');
 if(!description||description.length>250)invalid('Enter a short description of up to 250 characters.');
 if(!Object.hasOwn(TYPES,ext)||!filename.includes('.'))invalid('Choose a PDF, DOC, or DOCX file.');
 const data=body.data;
 if(typeof data!=='string'||!data||data.length>Math.ceil(MAX_BYTES/3)*4||!(/^[A-Za-z0-9+/]+={0,2}$/).test(data)||data.length%4)invalid('The file is invalid or exceeds 3 MB.');
 const bytes=Buffer.from(data,'base64');
 if(!bytes.length||bytes.length>MAX_BYTES||bytes.toString('base64')!==data)invalid('The file is invalid or exceeds 3 MB.');
 const pdf=bytes.subarray(0,5).toString()==='%PDF-';
 const doc=bytes.subarray(0,8).equals(Buffer.from('d0cf11e0a1b11ae1','hex'));
 // DOCX is an Office ZIP package. Check expected package entry names without decompressing user data.
 const docx=bytes.subarray(0,4).equals(Buffer.from('504b0304','hex'))&&bytes.includes(Buffer.from('[Content_Types].xml'))&&bytes.includes(Buffer.from('word/document.xml'))&&!bytes.includes(Buffer.from('word/vbaProject.bin'));
 if(!(ext==='pdf'?pdf:ext==='doc'?doc:docx))invalid('The document does not match the selected file type.');
 const encoded=Buffer.from(JSON.stringify({title,description,ext}),'utf8').toString('base64url');
 if(encoded.length>800)invalid('Please shorten the title or description.');
 return {title,description,ext,encoded,bytes};
}
function guideFromBlob(blob){
 const parts=blob.pathname.split('/');
 if(parts.length!==4||parts[0]!=='website-guides'||!UUID.test(parts[1])||!(/^[A-Za-z0-9_-]{1,800}$/).test(parts[2]))return null;
 try{
  const meta=JSON.parse(Buffer.from(parts[2],'base64url').toString('utf8'));
  if(typeof meta.title!=='string'||typeof meta.description!=='string'||!Object.hasOwn(TYPES,meta.ext)||parts[3]!=='document.'+meta.ext)return null;
  return {id:parts[1],title:meta.title,description:meta.description,extension:meta.ext,uploadedAt:blob.uploadedAt};
 }catch{return null;}
}
async function listGuides(){
 const guides=[];let cursor;
 do{
  const page=await list({prefix:PREFIX,limit:1000,...(cursor?{cursor}:{})});
  for(const blob of page.blobs){const guide=guideFromBlob(blob);if(guide)guides.push(guide);}
  cursor=page.hasMore?page.cursor:undefined;
 }while(cursor);
 return guides.sort((a,b)=>new Date(b.uploadedAt)-new Date(a.uploadedAt)||a.title.localeCompare(b.title));
}
export default async function handler(req,res){
 res.setHeader('Cache-Control','private, no-store');
 res.setHeader('X-Content-Type-Options','nosniff');
 if(!authorized(req)){
  res.setHeader('WWW-Authenticate','Basic realm="SOS Manager Dashboard", charset="UTF-8"');
  return res.status(401).json({error:'Dashboard login required.'});
 }
 try{
  if(req.method==='GET'){
   const id=req.query?.id;
   if(id!==undefined){
    if(typeof id!=='string'||!UUID.test(id))return res.status(404).json({error:'Guide not found.'});
    const page=await list({prefix:PREFIX+id+'/',limit:10});
    const blob=page.blobs.find(item=>guideFromBlob(item)?.id===id);
    if(!blob)return res.status(404).json({error:'Guide not found.'});
    const guide=guideFromBlob(blob);
    const file=await get(blob.pathname,{access:'private'});
    if(!file||file.statusCode!==200||!file.stream)return res.status(404).json({error:'Document not found.'});
    const bytes=Buffer.from(await new Response(file.stream).arrayBuffer());
    const filename=(guide.title.replace(/[^a-zA-Z0-9 _.-]/g,'_').slice(0,90)||'Guide')+'.'+guide.extension;
    res.setHeader('Content-Type',TYPES[guide.extension]);
    res.setHeader('Content-Disposition',(guide.extension==='pdf'?'inline':'attachment')+'; filename="'+filename+'"');
    res.setHeader('Content-Security-Policy',"default-src 'none'; frame-ancestors 'none'");
    return res.status(200).send(bytes);
   }
   return res.status(200).json({guides:await listGuides()});
  }
  if(req.method==='POST'){
   // JSON and a custom same-origin header prevent ordinary cross-site form submissions.
   if(req.headers['x-sos-guide-upload']!=='1'||!String(req.headers['content-type']||'').startsWith('application/json'))return res.status(403).json({error:'Invalid upload request.'});
   const origin=req.headers.origin;
   if(origin){
    let valid=false;try{valid=new URL(origin).host===req.headers.host;}catch{}
    if(!valid)return res.status(403).json({error:'Invalid upload origin.'});
   }
   let body=req.body;
   if(typeof body==='string'){try{body=JSON.parse(body);}catch{invalid('Invalid upload request.');}}
   const doc=parseUpload(body);
   const id=randomUUID();
   const pathname=PREFIX+id+'/'+doc.encoded+'/document.'+doc.ext;
   // Store metadata in the private pathname so the document and its card are published atomically.
   await put(pathname,doc.bytes,{access:'private',contentType:TYPES[doc.ext],addRandomSuffix:false,allowOverwrite:false});
   return res.status(201).json({guide:{id,title:doc.title,description:doc.description,extension:doc.ext,uploadedAt:new Date().toISOString()}});
  }
  res.setHeader('Allow','GET, POST');
  return res.status(405).json({error:'Method not allowed.'});
 }catch(error){
  if(error.status===400)return res.status(400).json({error:error.message});
  // Do not expose storage credentials, internal paths, or document data in error responses.
  return res.status(503).json({error:'Guide storage is temporarily unavailable. Please try again.'});
 }
}
