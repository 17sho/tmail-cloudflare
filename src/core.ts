export const mailCacheTtlSeconds=15;
export async function mailCacheKey(_url:string,target:string):Promise<string> {
  const digest=new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(target)));
  return 'mail:'+Array.from(digest.slice(0,16),b=>b.toString(16).padStart(2,'0')).join('');
}

function bytesToBase64Url(bytes:Uint8Array):string {
  let raw=''; for(const byte of bytes)raw+=String.fromCharCode(byte);
  return btoa(raw).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
}
async function pollSignature(secret:string,payload:string):Promise<string> {
  const key=await crypto.subtle.importKey('raw',new TextEncoder().encode(secret),{name:'HMAC',hash:'SHA-256'},false,['sign']);
  return bytesToBase64Url(new Uint8Array(await crypto.subtle.sign('HMAC',key,new TextEncoder().encode(payload))));
}
export async function createPollToken(secret:string,target:string,ip:string,nowSeconds=Math.floor(Date.now()/1000)):Promise<string> {
  const payload=`${nowSeconds+120}.${target}.${ip}`;
  return `${nowSeconds+120}.${await pollSignature(secret,payload)}`;
}
export async function validatePollToken(token:string,secret:string,target:string,ip:string,nowSeconds=Math.floor(Date.now()/1000)):Promise<boolean> {
  const [expiryText,signature,extra]=token.split('.'); const expiry=Number(expiryText);
  if(extra!==undefined||!Number.isSafeInteger(expiry)||expiry<nowSeconds||expiry>nowSeconds+120)return false;
  return timingSafeEqualText(signature,await pollSignature(secret,`${expiry}.${target}.${ip}`));
}

export interface AccountRow { id:string; label:string; username:string; password?:string; enabled:number|boolean }

export function validateTarget(value:unknown):string {
  const email=String(value ?? '').trim().toLowerCase();
  if (email.length > 254 || !/^[^\s@]{1,64}@[^\s@]+\.[^\s@]+$/.test(email)) throw new Error('请输入有效邮箱');
  return email;
}

export function sanitizeAccount(a:AccountRow) {
  return {id:a.id,label:a.label,username:a.username,enabled:Boolean(a.enabled),hasPassword:Boolean(a.password)};
}

export async function timingSafeEqualText(a:string,b:string):Promise<boolean> {
  const enc=new TextEncoder(); const aa=enc.encode(a); const bb=enc.encode(b);
  const size=Math.max(aa.length,bb.length,1); const ap=new Uint8Array(size); const bp=new Uint8Array(size);
  ap.set(aa.subarray(0,size)); bp.set(bb.subarray(0,size));
  const [ah,bh]=await Promise.all([crypto.subtle.digest('SHA-256',ap),crypto.subtle.digest('SHA-256',bp)]);
  let diff=0; const ha=new Uint8Array(ah); const hb=new Uint8Array(bh);
  for(let i=0;i<ha.length;i++) diff|=ha[i]^hb[i];
  return diff===0;
}

const enc2=new TextEncoder();
export function safeJsonParse<T=unknown>(s:string|null|undefined):T|null{try{return s?JSON.parse(s) as T:null}catch{return null}}

export function extractImapLiterals(bytes:Uint8Array):Uint8Array[] {
  const out:Uint8Array[]=[]; let offset=0;
  while(offset<bytes.length){
    const text=new TextDecoder('latin1').decode(bytes.slice(offset)); const m=/\{(\d+)\}\r\n/.exec(text); if(!m)break;
    const prefix=new TextEncoder().encode(text.slice(0,m.index+m[0].length)).length;
    const start=offset+prefix, length=Number(m[1]);
    if(!Number.isSafeInteger(length)||length<0||start+length>bytes.length)throw new Error('邮件格式异常');
    out.push(bytes.slice(start,start+length)); offset=start+length;
  }
  return out;
}

export function quoteImap(value:string):string {
  if(/[\0\r\n]/.test(value)) throw new Error('IMAP值无效');
  return `"${value.replace(/\\/g,'\\\\').replace(/"/g,'\\"')}"`;
}

export function parseImapSearch(text:string,max:number):string[] {
  const line=text.split(/\r?\n/).find(x=>/^\* SEARCH(?: |$)/.test(x)) ?? '';
  return line.replace(/^\* SEARCH\s*/, '').trim().split(/\s+/).filter(Boolean).slice(-max).reverse();
}

export async function checkAndConsumeQuota(db:D1Database,ip:string,day:string):Promise<void> {
  const sql=`INSERT INTO quota(day,key,count) VALUES(?,?,1)
    ON CONFLICT(day,key) DO UPDATE SET count=count+1 WHERE count < ?`;
  const ipResult=await db.prepare(sql).bind(day,`ip:${ip}`,20).run();
  if(Number(ipResult.meta.changes)!==1) throw new Error('今日查询额度已用完，请明天再试');
  const globalResult=await db.prepare(sql).bind(day,'global',2000).run();
  if(Number(globalResult.meta.changes)!==1) {
    await db.prepare('UPDATE quota SET count=MAX(count-1,0) WHERE day=? AND key=?').bind(day,`ip:${ip}`).run();
    throw new Error('今日查询额度已用完，请明天再试');
  }
}

export function escapeHtml(v:unknown):string {
  return String(v ?? '').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]!));
}

export function normalizeBlacklistEntry(value:unknown):string {
  const raw = String(value ?? '').trim().toLowerCase();
  if (!raw) throw new Error('请输入有效邮箱');
  if (raw.startsWith('@')) {
    const domain = raw.slice(1);
    if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/.test(domain)) throw new Error('域名格式无效');
    return '@' + domain;
  }
  if (raw.length > 254 || !/^[^\s@]{1,64}@[^\s@]+\.[^\s@]+$/.test(raw)) throw new Error('邮箱格式无效');
  return raw;
}

export function isBlacklistedQuery(target:string, entries:string[]):boolean {
  const t = String(target ?? '').toLowerCase().trim();
  return entries.some(e => e === t || (e.startsWith('@') && t.endsWith(e)));
}

const PBKDF2_ITERATIONS=100000;
function bytesToBase64(bytes:ArrayBuffer):string {
  const arr=new Uint8Array(bytes);
  let raw=''; for(const b of arr) raw+=String.fromCharCode(b);
  return btoa(raw);
}
function bytesToB64(u8:Uint8Array):string{return bytesToBase64(u8.slice().buffer)}
function base64ToBytes(s:string):Uint8Array {
  const bin=atob(s); const out=new Uint8Array(bin.length);
  for(let i=0;i<bin.length;i++) out[i]=bin.charCodeAt(i);
  return out;
}
async function pbkdf2(pw:string,salt:Uint8Array,iterations:number):Promise<Uint8Array> {
  const key=await crypto.subtle.importKey('raw',new TextEncoder().encode(pw),'PBKDF2',false,['deriveBits']);
  const bits=await crypto.subtle.deriveBits({name:'PBKDF2',hash:'SHA-256',salt:salt.slice(),iterations},key,256);
  return new Uint8Array(bits);
}
export async function hashPassword(password:string):Promise<string> {
  const salt=new Uint8Array(16); crypto.getRandomValues(salt);
  const bits=await pbkdf2(password,salt,PBKDF2_ITERATIONS);
  return `${PBKDF2_ITERATIONS}$${bytesToB64(salt)}$${bytesToB64(bits)}`;
}
export async function verifyPassword(password:string,stored:string):Promise<boolean> {
  try {
    const [iterText,saltB64,hashB64]=stored.split('$');
    const iterations=Number(iterText);
    const bits=await pbkdf2(password,base64ToBytes(saltB64),iterations);
    return await timingSafeEqualText(bytesToB64(bits),hashB64);
  } catch { return false; }
}
export async function verifyAdmin(db:D1Database,password:string,envAdminPassword:string):Promise<boolean> {
  const row=await db.prepare('SELECT password_hash FROM admin_auth LIMIT 1').first<{password_hash:string}>();
  if(row?.password_hash) return verifyPassword(password,row.password_hash);
  return timingSafeEqualText(password,envAdminPassword);
}
export async function setAdminPassword(db:D1Database,password:string):Promise<void> {
  const hash=await hashPassword(password);
  await db.prepare('DELETE FROM admin_auth').run();
  await db.prepare('INSERT INTO admin_auth(password_hash) VALUES(?)').bind(hash).run();
}

export const DEFAULT_CODE_RULES={keywords:['验证码','校验码','动态码','安全码','临时代码','临时登录代码','登录代码','verification code','security code','one-time code','otp','pin','access code','launch code','code'],minLength:4,maxLength:8,allowAlphanumeric:true};
export interface CodeRules {keywords:string[];minLength:number;maxLength:number;allowAlphanumeric:boolean}
export function normalizeCodeRules(raw:Partial<CodeRules>|Record<string,unknown>|null|undefined):CodeRules {
  const source=(raw??{}) as Record<string,unknown>; const incoming=Array.isArray(source.keywords)?source.keywords:String(source.keywords??'').split(/\r?\n/);
  const keywords=[...new Set(incoming.map(x=>String(x).trim()).filter(Boolean))].slice(0,100);
  const minLength=Math.max(3,Math.min(12,Number(source.minLength??source.min_length)||4));
  const maxLength=Math.max(minLength,Math.min(12,Number(source.maxLength??source.max_length)||8));
  const allowRaw=source.allowAlphanumeric??source.allow_alphanumeric;
  return {keywords:keywords.length?keywords:[...DEFAULT_CODE_RULES.keywords],minLength,maxLength,allowAlphanumeric:allowRaw===undefined?true:Boolean(allowRaw)};
}
function regexEscape(value:string):string{return value.replace(/[.*+?^${}()|[\]\\]/g,'\\$&').replace(/\\ /g,'\\s+')}
export function extractVerificationCodes(subject:string,body:string,rules:CodeRules=DEFAULT_CODE_RULES):string[] {
  const r=normalizeCodeRules(rules); const text=`${subject||''}\n${body||''}`;
  const label=`(?:${r.keywords.map(regexEscape).join('|')})`; const token=`(?<code>[A-Za-z0-9]{${r.minLength},${r.maxLength}})`;
  const patterns=[new RegExp(label+'[^A-Za-z0-9\\n]{0,12}'+token,'gi'),new RegExp(label+'[^\\n]{0,80}?(?:below|如下|：|:)\\s*'+token,'gi'),new RegExp(label+'[^\\n]{0,24}?\\b(?:is|为|是)\\s*'+token,'gi'),new RegExp('\\b(?:use|enter|输入)\\s+'+token+'[^\\n]{0,24}?\\b(?:to\\s+(?:verify|login)|登录|验证)','gi'),new RegExp(token+'[^A-Za-z0-9\\n]{0,8}'+label,'gi')];
  const found:{at:number;code:string}[]=[];
  for(const pattern of patterns)for(const match of text.matchAll(pattern)){const code=match.groups?.code??'';if(!code||/^[A-Za-z]+$/.test(code)||(!r.allowAlphanumeric&&!/^\d+$/.test(code)))continue;const at=(match.index??0)+match[0].indexOf(code),before=text[at-1]||'',after=text[at+code.length]||'',next=text[at+code.length+1]||'';if('.@/_-'.includes(before)||'@/_-'.includes(after)||(after==='.'&&/[A-Za-z0-9]/.test(next)))continue;found.push({at,code:code.toUpperCase()});}
  return [...new Map(found.sort((a,b)=>a.at-b.at).map(x=>[x.code,x.code])).values()].slice(0,3);
}

export interface Settings { searchSinceDays:number; maxEmails:number; codeRules:CodeRules }
export async function getSettings(db:D1Database):Promise<Settings> {
  const rows=await db.prepare('SELECT key,value FROM settings').all<{key:string;value:string}>();
  const map=new Map(rows.results.map(r=>[r.key,r.value]));
  const days=Math.max(1,Math.min(30,Number(map.get('search_since_days')||2)||2));
  const max=Math.max(1,Math.min(200,Number(map.get('max_emails')||20)||20));
  const stored=safeJsonParse<Record<string,unknown>>(map.get('code_rules'));
  return {searchSinceDays:days,maxEmails:max,codeRules:normalizeCodeRules(stored)};
}
export async function saveSettings(db:D1Database,s:Pick<Settings,'searchSinceDays'|'maxEmails'> & {codeRules?:CodeRules}):Promise<void> {
  await db.prepare(`INSERT INTO settings(key,value) VALUES('search_since_days',?)
    ON CONFLICT(key) DO UPDATE SET value=excluded.value`).bind(String(s.searchSinceDays)).run();
  await db.prepare(`INSERT INTO settings(key,value) VALUES('max_emails',?)
    ON CONFLICT(key) DO UPDATE SET value=excluded.value`).bind(String(s.maxEmails)).run();
  if(s.codeRules) await db.prepare(`INSERT INTO settings(key,value) VALUES('code_rules',?)
    ON CONFLICT(key) DO UPDATE SET value=excluded.value`).bind(JSON.stringify(normalizeCodeRules(s.codeRules))).run();
}

export type ShareState='active'|'missing'|'invalid'|'revoked'|'expired'|'exhausted';
export interface ShareLink {token:string;email:string;created_at:number;expires_at:number;max_uses:number;uses:number;enabled:number|boolean}
export function shareState(link:ShareLink|null|undefined,now=Math.floor(Date.now()/1000)):ShareState {if(!link)return 'invalid';if(!Boolean(link.enabled))return 'revoked';if(Number(link.expires_at)<=now)return'expired';if(Number(link.uses)>=Number(link.max_uses))return'exhausted';return'active'}
export function createShareToken():string {const bytes=new Uint8Array(24);crypto.getRandomValues(bytes);return bytesToBase64Url(bytes)}
export function normalizeShareLimits(minutes:unknown,maxUses:unknown){return {minutes:Math.max(1,Math.min(10080,Number(minutes)||60)),maxUses:Math.max(1,Math.min(1000,Number(maxUses)||1))}}

export interface AccountHealth {status:'unknown'|'ok'|'error'|'paused';consecutive_failures:number;open_until:number;last_success?:string|null;last_failure?:string|null;last_error?:string|null}
export const CIRCUIT_FAILURE_THRESHOLD=3,CIRCUIT_COOLDOWN_SECONDS=120;
export function healthStatus(row:Partial<AccountHealth>|null,now=Math.floor(Date.now()/1000)):AccountHealth['status'] {if(!row)return'unknown';if(Number(row.open_until||0)>now)return'paused';return row.status==='ok'?'ok':Number(row.consecutive_failures||0)>0?'error':'unknown'}
export function nextHealth(current:Partial<AccountHealth>|null,ok:boolean,now=Math.floor(Date.now()/1000),error=''):AccountHealth {const failures=ok?0:Number(current?.consecutive_failures||0)+1;return {status:ok?'ok':failures>=CIRCUIT_FAILURE_THRESHOLD?'paused':'error',consecutive_failures:failures,open_until:!ok&&failures>=CIRCUIT_FAILURE_THRESHOLD?now+CIRCUIT_COOLDOWN_SECONDS:0,last_success:ok?new Date(now*1000).toISOString():current?.last_success??null,last_failure:ok?current?.last_failure??null:new Date(now*1000).toISOString(),last_error:ok?'':error};}

export interface ViewRecord { email:string; count:number; times:string[] }
export async function logEmailView(db:D1Database,targetEmail:string,now=new Date()):Promise<void> {
  const key=String(targetEmail).toLowerCase().trim();
  if(!key||!key.includes('@')) return;
  const ts=`${now.toLocaleString('zh-CN',{timeZone:'Asia/Shanghai',year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit',hour12:false}).replaceAll('/','-')} 北京时间`;
  const row=await db.prepare('SELECT count,times FROM view_logs WHERE email=?').bind(key).first<{count:number;times:string}>();
  const times=row?.times?JSON.parse(row.times):[];
  times.unshift(ts);
  const trimmed=times.slice(0,200);
  if(row) await db.prepare('UPDATE view_logs SET count=count+1,times=? WHERE email=?').bind(JSON.stringify(trimmed),key).run();
  else await db.prepare('INSERT INTO view_logs(email,count,times) VALUES(?,1,?)').bind(key,JSON.stringify(trimmed)).run();
}
export async function getViewRecords(db:D1Database):Promise<ViewRecord[]> {
  const rows=await db.prepare('SELECT email,count,times FROM view_logs').all<{email:string;count:number;times:string}>();
  return rows.results.map(r=>({email:r.email,count:Number(r.count)||0,times:(()=>{try{const t=JSON.parse(r.times);return Array.isArray(t)?t:[]}catch{return []}})()}))
    .sort((a,b)=>b.count-a.count || b.times[0]?.localeCompare(a.times[0]||'')||0);
}

export async function getViewRecordsPage(db:D1Database,page=1,perPage=10,query=''):Promise<{records:ViewRecord[];page:number;pages:number;total:number}> {
  const q=String(query).trim().toLowerCase().slice(0,254);
  const where=q?' WHERE lower(email) LIKE ? ESCAPE \'\\\'':'';
  const like=`%${q.replace(/[\\%_]/g,'\\$&')}%`;
  const countStmt=db.prepare(`SELECT COUNT(*) AS total FROM view_logs${where}`);
  const totalRow=await (q?countStmt.bind(like):countStmt).first<{total:number}>();
  const total=Math.max(0,Number(totalRow?.total)||0);
  const pages=Math.max(1,Math.ceil(total/perPage));
  const safePage=Math.max(1,Math.min(Math.floor(Number(page)||1),pages));
  const offset=(safePage-1)*perPage;
  const stmt=db.prepare(`SELECT email,count,times FROM view_logs${where}
    ORDER BY count DESC, json_extract(times,'$[0]') DESC LIMIT ? OFFSET ?`);
  const rows=await (q?stmt.bind(like,perPage,offset):stmt.bind(perPage,offset)).all<{email:string;count:number;times:string}>();
  const records=rows.results.map(r=>({email:r.email,count:Number(r.count)||0,times:(()=>{try{const t=JSON.parse(r.times);return Array.isArray(t)?t:[]}catch{return []}})()}));
  return {records,page:safePage,pages,total};
}

export interface ViewStats {today_queries:number;today_unique:number;total_queries:number;total_unique:number;top:{email:string;count:number;today:number}[]}
export async function getViewStats(db:D1Database,now=new Date()):Promise<ViewStats> {
  const records=await getViewRecords(db);
  const today=new Intl.DateTimeFormat('en-CA',{timeZone:'Asia/Shanghai',year:'numeric',month:'2-digit',day:'2-digit'}).format(now);
  const withToday=records.map(r=>({...r,today:r.times.filter(t=>t.startsWith(today)).length}));
  return {today_queries:withToday.reduce((n,r)=>n+r.today,0),today_unique:withToday.filter(r=>r.today>0).length,
    total_queries:records.reduce((n,r)=>n+r.count,0),total_unique:records.length,
    top:withToday.slice(0,10).map(({email,count,today})=>({email,count,today}))};
}

export interface AccountRecord {
  id:string; account_name:string; provider:string; enabled:boolean;
  imap_host:string; imap_port:number; use_ssl:boolean;
  imap_user:string; imap_password:string; mailbox:string; priority:number; timeout_seconds:number;
}
export function normalizeAccountInput(raw:Record<string,unknown>):AccountRecord {
  const password=String(raw.imap_password??'').trim();
  return {
    id:String(raw.id??`acc-${Date.now().toString(36)}${Math.random().toString(36).slice(2,8)}`),
    account_name:String(raw.account_name??'').trim()||'mail1',
    provider:['gmail','qq','outlook','icloud','netease163','netease126','sina','yahoo','zoho','custom'].includes(String(raw.provider))?String(raw.provider):'custom',
    enabled:String(raw.enabled)?String(raw.enabled).toLowerCase()!=='false'&&String(raw.enabled)!=='0':true,
    imap_host:String(raw.imap_host??'').trim(),
    imap_port:Math.max(1,Math.min(65535,Number(raw.imap_port)||993)),
    use_ssl:String(raw.use_ssl)?String(raw.use_ssl).toLowerCase()!=='false'&&String(raw.use_ssl)!=='0':true,
    imap_user:String(raw.imap_user??'').trim(),
    imap_password:password,
    mailbox:String(raw.mailbox??'INBOX').trim()||'INBOX',
    priority:Math.max(1,Math.min(999,Number(raw.priority)||100)),
    timeout_seconds:Math.max(3,Math.min(60,Number(raw.timeout_seconds)||12)),
  };
}
export function validateAccount(a:AccountRecord):void {
  if(!/^[^\s@]{1,64}@[^\s@]+\.[^\s@]+$/.test(a.imap_user)) throw new Error('邮箱格式不正确');
  if(!a.imap_password) throw new Error('首次添加必须填写 IMAP 授权码');
  if(!a.imap_host) throw new Error('IMAP 地址不能为空');
}
export function publicAccount(a:AccountRecord) {
  return {id:a.id,account_name:a.account_name,provider:a.provider,enabled:a.enabled,
    imap_host:a.imap_host,imap_port:a.imap_port,use_ssl:a.use_ssl,imap_user:a.imap_user,
    hasPassword:Boolean(a.imap_password),mailbox:a.mailbox,priority:a.priority,timeout_seconds:a.timeout_seconds};
}
