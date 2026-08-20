import { checkAndConsumeQuota, createPollToken, createShareToken, escapeHtml, extractVerificationCodes, getSettings, getViewRecordsPage, getViewStats, healthStatus, isBlacklistedQuery, logEmailView, mailCacheKey, mailCacheTtlSeconds, nextHealth, normalizeBlacklistEntry, normalizeAccountInput, normalizeCodeRules, normalizeShareLimits, publicAccount, saveSettings, setAdminPassword, shareState, validateAccount, validatePollToken, validateTarget, verifyAdmin, type AccountHealth, type AccountRecord, type Settings, type ShareLink } from './core';
import { fetchMailbox, testMailboxConnection } from './imap';

interface Env { DB:D1Database; IMAP_HOST:string; IMAP_PORT:string; IMAP_USER:string; IMAP_PASSWORD:string; ADMIN_PASSWORD:string }
const jsonHeaders={'content-type':'application/json; charset=utf-8','cache-control':'no-store','x-content-type-options':'nosniff'};
const securityHeaders={'content-security-policy':"default-src 'self'; style-src 'self'; script-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",'referrer-policy':'no-referrer','x-content-type-options':'nosniff','x-frame-options':'DENY','permissions-policy':'camera=(), microphone=(), geolocation=()'};
// 管理后台页面动态注入内联样式与事件处理器，需放行 unsafe-inline（仅限 /admin 文档）；首页与 API 保持严格 CSP
const adminPageHeaders={'content-security-policy':"default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",'referrer-policy':'no-referrer','x-content-type-options':'nosniff','x-frame-options':'DENY','permissions-policy':'camera=(), microphone=(), geolocation=()'};
function json(data:unknown,status=200){return new Response(JSON.stringify(data),{status,headers:jsonHeaders})}
function ip(req:Request){return req.headers.get('CF-Connecting-IP')||'unknown'}
function day(){return new Date().toISOString().slice(0,10)}
function bearer(req:Request){return req.headers.get('authorization')?.replace(/^Bearer\s+/i,'')||''}
function rowToAccount(r:Record<string,unknown>):AccountRecord {
  return {id:String(r.id),account_name:String(r.account_name||'mail1'),provider:String(r.provider||'custom'),
    enabled:Boolean(Number(r.enabled)),imap_host:String(r.imap_host||''),imap_port:Number(r.imap_port)||993,
    use_ssl:Boolean(Number(r.use_ssl)),imap_user:String(r.imap_user||''),imap_password:String(r.imap_password||''),
    mailbox:String(r.mailbox||'INBOX'),priority:Number(r.priority)||100,timeout_seconds:Number(r.timeout_seconds)||12};
}
async function authed(req:Request,env:Env){return verifyAdmin(env.DB,bearer(req),env.ADMIN_PASSWORD)}
function sharePage(title:string,detail:string){return new Response(`<!doctype html><html lang="zh-CN"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${escapeHtml(title)}</title><link rel="stylesheet" href="/app.css?v=9"></head><body><main class="container public-page share-invalid-page"><section class="card share-invalid-card" role="alert"><div class="share-invalid-icon">!</div><h1>${escapeHtml(title)}</h1><p>${escapeHtml(detail)}</p></section></main></body></html>`,{status:410,headers:{'content-type':'text/html; charset=utf-8'}})}
const shareMessages:Record<string,[string,string]>={missing:['链接无效','该临时查询链接不存在或地址不完整，请检查链接。'],invalid:['链接无效','该临时查询链接不存在或地址不完整，请检查链接。'],revoked:['链接已撤销','该临时查询链接已被管理员撤销，请联系管理员重新生成。'],expired:['链接已过期','该临时查询链接已超过有效期，请联系管理员重新生成。'],exhausted:['使用次数已用完','该临时查询链接已达到使用次数上限，请联系管理员重新生成。']};
function withShare(html:string,link:ShareLink){return html.replace('id="email" type="email"','id="email" type="email" value="'+escapeHtml(link.email)+'" readonly').replace('</form>','<input id="share-token" type="hidden" value="'+escapeHtml(link.token)+'"></form>')}
async function accountHealth(db:D1Database,id:string){const row=await db.prepare('SELECT * FROM account_health WHERE account_id=?').bind(id).first<AccountHealth>();return {...row,status:healthStatus(row)} }
async function recordAccountResult(db:D1Database,acc:AccountRecord,ok:boolean,elapsed:number,emailCount:number,error=''){
  await db.prepare(`INSERT INTO account_performance(account_id,queries,successes,failures,emails,total_ms,last_ms,last_error,last_at) VALUES(?,1,?,?,?,?,?,?,?) ON CONFLICT(account_id) DO UPDATE SET queries=queries+1,successes=successes+excluded.successes,failures=failures+excluded.failures,emails=emails+excluded.emails,total_ms=total_ms+excluded.total_ms,last_ms=excluded.last_ms,last_error=excluded.last_error,last_at=excluded.last_at`).bind(acc.id,ok?1:0,ok?0:1,emailCount,elapsed,elapsed,error,new Date().toISOString()).run();
  const current=await db.prepare('SELECT * FROM account_health WHERE account_id=?').bind(acc.id).first<AccountHealth>();const h=nextHealth(current,ok,Math.floor(Date.now()/1000),error);
  await db.prepare(`INSERT INTO account_health(account_id,status,consecutive_failures,open_until,last_success,last_failure,last_error) VALUES(?,?,?,?,?,?,?) ON CONFLICT(account_id) DO UPDATE SET status=excluded.status,consecutive_failures=excluded.consecutive_failures,open_until=excluded.open_until,last_success=excluded.last_success,last_failure=excluded.last_failure,last_error=excluded.last_error`).bind(acc.id,h.status,h.consecutive_failures,h.open_until,h.last_success||null,h.last_failure||null,h.last_error||'').run();
}
async function withTimeout<T>(promise:Promise<T>,seconds:number):Promise<T>{let timer:number|undefined;try{return await Promise.race([promise,new Promise<T>((_,reject)=>{timer=setTimeout(()=>reject(new Error('连接超时')),seconds*1000) as unknown as number})])}finally{if(timer!==undefined)clearTimeout(timer)}}

export default {async fetch(req:Request,env:Env):Promise<Response>{
  const u=new URL(req.url); let response:Response|undefined;
  try{
    if(req.method==='GET'&&u.pathname.startsWith('/share/')){
      const token=decodeURIComponent(u.pathname.slice(7));
      const link=token?await env.DB.prepare('SELECT * FROM share_links WHERE token=?').bind(token).first<ShareLink>():null;
      const state=token?shareState(link):'missing';
      if(state!=='active'){const m=shareMessages[state]||shareMessages.invalid;response=sharePage(m[0],m[1]);}
      else response=new Response(withShare(INDEX_HTML,link!),{headers:{'content-type':'text/html; charset=utf-8'}});
    } else if(req.method==='GET'&&u.pathname==='/') response=new Response(INDEX_HTML,{headers:{'content-type':'text/html; charset=utf-8'}});
    else if(req.method==='GET'&&u.pathname==='/app.css') response=new Response(CSS,{headers:{'content-type':'text/css; charset=utf-8','cache-control':'public,max-age=3600'}});
    else if(req.method==='GET'&&u.pathname==='/app.js') response=new Response(JS,{headers:{'content-type':'application/javascript; charset=utf-8','cache-control':'public,max-age=3600'}});
    else if(req.method==='GET'&&u.pathname==='/admin.js') response=new Response(ADMIN_JS,{headers:{'content-type':'application/javascript; charset=utf-8','cache-control':'public,max-age=3600'}});
    else if(req.method==='POST'&&u.pathname==='/api/fetch-emails'){
      const body=await req.json<{email?:string;share_token?:string;refresh?:boolean}>();
      const target=validateTarget(body.email); const shareToken=String(body.share_token||'');
      const requestedRefresh=u.searchParams.get('refresh')==='1'||body.refresh===true;
      const pollToken=req.headers.get('x-poll-token')||'';
      const validPoll=Boolean(pollToken)&&await validatePollToken(pollToken,env.ADMIN_PASSWORD,target,ip(req));
      const forceRefresh=requestedRefresh&&validPoll;
      if(shareToken){
        const link=await env.DB.prepare('SELECT * FROM share_links WHERE token=? AND email=?').bind(shareToken,target).first<ShareLink>();
        const pollingAllowed=forceRefresh&&link&&Boolean(link.enabled)&&Number(link.expires_at)>Math.floor(Date.now()/1000);
        if(!pollingAllowed&&shareState(link)!=='active') {response=json({ok:false,error:'分享链接无效、已过期或已用完'},403);}
        else if(!forceRefresh){const consumed=await env.DB.prepare('UPDATE share_links SET uses=uses+1 WHERE token=? AND email=? AND enabled=1 AND expires_at>? AND uses<max_uses').bind(shareToken,target,Math.floor(Date.now()/1000)).run();if(Number(consumed.meta.changes)!==1)response=json({ok:false,error:'分享链接已失效'},403);}
      }
      if(!response) {
      if(!forceRefresh) await logEmailView(env.DB,target);
      const cacheKey=await mailCacheKey(req.url,target);
      const cacheRequest=new Request(`https://tmail-cache.invalid/${cacheKey}`);
      const cache=await caches.open('tmail-latest-v1');
      const cached=forceRefresh?undefined:await cache.match(cacheRequest);
      if(cached) response=json({...await cached.json<Record<string,unknown>>(),cached:true});
      else {
        const {results}=await env.DB.prepare('SELECT entry FROM blacklist').all<{entry:string}>();
        const blocked=isBlacklistedQuery(target,results.map(r=>r.entry));
        if(blocked){
          response=json({ok:true,target_email:target,emails:[],warnings:[],poll_token:await createPollToken(env.ADMIN_PASSWORD,target,ip(req))});
        } else {
          if(!validPoll) await checkAndConsumeQuota(env.DB,ip(req),day());
          const settings=await getSettings(env.DB);
          const rows=await env.DB.prepare('SELECT * FROM accounts WHERE enabled=1 ORDER BY priority ASC, account_name ASC').all();
          const accounts=rows.results.map(rowToAccount);
          if(!accounts.length) throw new Error('管理员尚未配置启用的 IMAP 账号');
          const emails:any[]=[]; const warnings:{source:string;error:string}[]=[];
          for(const acc of accounts){
            const health=await accountHealth(env.DB,acc.id);if(health.status==='paused'){warnings.push({source:acc.account_name,error:'暂时停用，稍后自动重试'});continue;}
            const started=Date.now();
            try{ const r=await withTimeout(fetchMailbox(acc,target,settings.maxEmails,settings.searchSinceDays),acc.timeout_seconds);for(const m of r.emails)emails.push({...m,source:acc.account_name,codes:extractVerificationCodes(m.subject,m.body,settings.codeRules)});await recordAccountResult(env.DB,acc,true,Date.now()-started,r.emails.length); }
            catch(e){const error=e instanceof Error&&e.message==='连接超时'?'连接超时':'连接或读取失败';await recordAccountResult(env.DB,acc,false,Date.now()-started,0,error);warnings.push({source:acc.account_name,error});}
          }
          const payload={ok:true,target_email:target,emails,warnings,poll_token:validPoll?pollToken:await createPollToken(env.ADMIN_PASSWORD,target,ip(req))};
          const cacheResponse=json(payload);
          cacheResponse.headers.set('cache-control',`public,max-age=${mailCacheTtlSeconds}`);
          await cache.put(cacheRequest,cacheResponse);
          response=json({...payload,cached:false});
        }
      }}
    } else if(req.method==='GET'&&u.pathname==='/admin') response=new Response(ADMIN_HTML,{headers:{'content-type':'text/html; charset=utf-8'}});
    else if(req.method==='GET'&&u.pathname==='/api/admin/status'){
      if(!await verifyAdmin(env.DB,bearer(req),env.ADMIN_PASSWORD)) response=json({ok:false,error:'未授权'},401);
      else {
        const settings=await getSettings(env.DB);
        const rows=await env.DB.prepare('SELECT * FROM accounts').all();
        const accounts=rows.results.map(rowToAccount).map(publicAccount);
        response=json({ok:true,accounts,settings:{search_since_days:settings.searchSinceDays,max_emails:settings.maxEmails,code_rules:{keywords:settings.codeRules.keywords,min_length:settings.codeRules.minLength,max_length:settings.codeRules.maxLength,allow_alphanumeric:settings.codeRules.allowAlphanumeric}},limits:{globalDaily:2000,perIpDaily:20}});
      }
    } else if(req.method==='GET'&&u.pathname==='/api/admin/blacklist'){
      if(!await verifyAdmin(env.DB,bearer(req),env.ADMIN_PASSWORD)) response=json({ok:false,error:'未授权'},401);
      else { const {results}=await env.DB.prepare('SELECT entry, created_at FROM blacklist ORDER BY created_at DESC').all(); response=json({ok:true,entries:results}); }
    } else if(req.method==='POST'&&u.pathname==='/api/admin/blacklist'){
      if(!await verifyAdmin(env.DB,bearer(req),env.ADMIN_PASSWORD)) response=json({ok:false,error:'未授权'},401);
      else {
        const entry=normalizeBlacklistEntry((await req.json<{entry?:string}>()).entry);
        const ins=await env.DB.prepare('INSERT OR IGNORE INTO blacklist(entry,created_at) VALUES(?,?)').bind(entry,new Date().toISOString()).run();
        if(Number(ins.meta.changes)!==1) response=json({ok:false,error:'已在黑名单中'},409);
        else response=json({ok:true,entry});
      }
    } else if(req.method==='DELETE'&&u.pathname==='/api/admin/blacklist'){
      if(!await verifyAdmin(env.DB,bearer(req),env.ADMIN_PASSWORD)) response=json({ok:false,error:'未授权'},401);
      else {
        const entry=normalizeBlacklistEntry(u.searchParams.get('entry')||'');
        const del=await env.DB.prepare('DELETE FROM blacklist WHERE entry=?').bind(entry).run();
        if(Number(del.meta.changes)!==1) response=json({ok:false,error:'不在黑名单中'},404);
        else response=json({ok:true,entry});
      }
    } else if(req.method==='POST'&&u.pathname==='/api/admin/accounts'){
      if(!await verifyAdmin(env.DB,bearer(req),env.ADMIN_PASSWORD)) response=json({ok:false,error:'未授权'},401);
      else {
        const body=await req.json<{account?:Record<string,unknown>}>();
        const acc=normalizeAccountInput(body.account??{});
        const existing=await env.DB.prepare('SELECT * FROM accounts WHERE id=?').bind(acc.id).first();
        if(existing){ if(!acc.imap_password) acc.imap_password=String(existing.imap_password||''); }
        if(!acc.imap_password) throw new Error('首次添加必须填写 IMAP 授权码');
        validateAccount(acc);
        await env.DB.prepare(`INSERT INTO accounts(id,account_name,provider,enabled,imap_host,imap_port,use_ssl,imap_user,imap_password,mailbox,priority,timeout_seconds)
          VALUES(?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET
          account_name=excluded.account_name,provider=excluded.provider,enabled=excluded.enabled,
          imap_host=excluded.imap_host,imap_port=excluded.imap_port,use_ssl=excluded.use_ssl,
          imap_user=excluded.imap_user,imap_password=excluded.imap_password,mailbox=excluded.mailbox,priority=excluded.priority,timeout_seconds=excluded.timeout_seconds`)
          .bind(acc.id,acc.account_name,acc.provider,acc.enabled?1:0,acc.imap_host,acc.imap_port,acc.use_ssl?1:0,acc.imap_user,acc.imap_password,acc.mailbox,acc.priority,acc.timeout_seconds).run();
        response=json({ok:true,account:publicAccount(acc)});
      }
    } else if(req.method==='DELETE'&&u.pathname==='/api/admin/accounts'){
      if(!await verifyAdmin(env.DB,bearer(req),env.ADMIN_PASSWORD)) response=json({ok:false,error:'未授权'},401);
      else {
        const id=String(u.searchParams.get('id')||'');
        const del=await env.DB.prepare('DELETE FROM accounts WHERE id=?').bind(id).run();
        if(Number(del.meta.changes)!==1) response=json({ok:false,error:'账号不存在'},404);
        else response=json({ok:true,id});
      }
    } else if(req.method==='POST'&&u.pathname==='/api/admin/settings'){
      if(!await verifyAdmin(env.DB,bearer(req),env.ADMIN_PASSWORD)) response=json({ok:false,error:'未授权'},401);
      else {
        const body=await req.json<{search_since_days?:unknown;max_emails?:unknown}>();
        const current=await getSettings(env.DB);const s:Settings={searchSinceDays:Math.max(1,Math.min(30,Number(body.search_since_days)||2)),maxEmails:Math.max(1,Math.min(200,Number(body.max_emails)||20)),codeRules:current.codeRules};
        await saveSettings(env.DB,s);
        response=json({ok:true,settings:{search_since_days:s.searchSinceDays,max_emails:s.maxEmails}});
      }
    } else if(req.method==='POST'&&u.pathname==='/api/admin/code-rules'){
      if(!await authed(req,env))response=json({ok:false,error:'未授权'},401);else{const b=await req.json<Record<string,unknown>>();const current=await getSettings(env.DB);const rules=normalizeCodeRules(b);await saveSettings(env.DB,{...current,codeRules:rules});response=json({ok:true,message:'验证码规则已保存',code_rules:rules});}
    } else if(req.method==='POST'&&u.pathname==='/api/admin/code-rules/test'){
      if(!await authed(req,env))response=json({ok:false,error:'未授权'},401);else{const b=await req.json<{subject?:string;body?:string}>();const s=await getSettings(env.DB);response=json({ok:true,codes:extractVerificationCodes(String(b.subject||''),String(b.body||''),s.codeRules)});}
    } else if(u.pathname==='/api/admin/share-links'&&req.method==='GET'){
      if(!await authed(req,env))response=json({ok:false,error:'未授权'},401);else{const rows=await env.DB.prepare('SELECT * FROM share_links ORDER BY created_at DESC LIMIT 100').all<ShareLink>();response=json({ok:true,links:rows.results.map(x=>({...x,state:shareState(x),url:`${u.origin}/share/${encodeURIComponent(x.token)}`}))});}
    } else if(u.pathname==='/api/admin/share-links'&&req.method==='POST'){
      if(!await authed(req,env))response=json({ok:false,error:'未授权'},401);else{const b=await req.json<{email?:unknown;minutes?:unknown;max_uses?:unknown}>();const email=validateTarget(b.email),limits=normalizeShareLimits(b.minutes,b.max_uses),now=Math.floor(Date.now()/1000),token=createShareToken();await env.DB.prepare('INSERT INTO share_links(token,email,created_at,expires_at,max_uses,uses,enabled) VALUES(?,?,?,?,?,0,1)').bind(token,email,now,now+limits.minutes*60,limits.maxUses).run();response=json({ok:true,message:'分享链接已创建',link:{token,email,created_at:now,expires_at:now+limits.minutes*60,max_uses:limits.maxUses,uses:0,state:'active',url:`${u.origin}/share/${encodeURIComponent(token)}`}});}
    } else if(req.method==='POST'&&/^\/api\/admin\/share-links\/[^/]+\/revoke$/.test(u.pathname)){
      if(!await authed(req,env))response=json({ok:false,error:'未授权'},401);else{const token=decodeURIComponent(u.pathname.split('/')[4]);const r=await env.DB.prepare('UPDATE share_links SET enabled=0 WHERE token=?').bind(token).run();response=Number(r.meta.changes)?json({ok:true,message:'分享链接已撤销'}):json({ok:false,error:'分享链接不存在'},404);}
    } else if(req.method==='DELETE'&&u.pathname.startsWith('/api/admin/share-links/')){
      if(!await authed(req,env))response=json({ok:false,error:'未授权'},401);else{const token=decodeURIComponent(u.pathname.split('/')[4]);const r=await env.DB.prepare('DELETE FROM share_links WHERE token=?').bind(token).run();response=Number(r.meta.changes)?json({ok:true,message:'分享记录已删除'}):json({ok:false,error:'分享链接不存在'},404);}
    } else if(req.method==='GET'&&u.pathname==='/api/admin/account-performance'){
      if(!await authed(req,env))response=json({ok:false,error:'未授权'},401);else{const rows=await env.DB.prepare(`SELECT a.id,a.account_name AS name,a.priority,a.timeout_seconds AS timeout,p.queries,p.successes,p.failures,p.emails,p.last_ms,CASE WHEN p.queries>0 THEN CAST(p.total_ms/p.queries AS INTEGER) END AS avg_ms,p.last_error,p.last_at,h.status,h.consecutive_failures,h.open_until,h.last_success,h.last_failure FROM accounts a LEFT JOIN account_performance p ON p.account_id=a.id LEFT JOIN account_health h ON h.account_id=a.id ORDER BY a.priority,a.account_name`).all();response=json({ok:true,performance:rows.results});}
    } else if(req.method==='GET'&&u.pathname==='/api/admin/account-health'){
      if(!await authed(req,env))response=json({ok:false,error:'未授权'},401);else{const rows=await env.DB.prepare('SELECT a.id,h.* FROM accounts a LEFT JOIN account_health h ON h.account_id=a.id').all<Record<string,unknown>>();response=json({ok:true,health:Object.fromEntries(rows.results.map(x=>[String(x.id),{...x,status:healthStatus(x as Partial<AccountHealth>)}]))});}
    } else if(req.method==='POST'&&/^\/api\/admin\/accounts\/[^/]+\/(test|reset)$/.test(u.pathname)){
      if(!await authed(req,env))response=json({ok:false,error:'未授权'},401);else{const parts=u.pathname.split('/'),id=decodeURIComponent(parts[4]),action=parts[5],row=await env.DB.prepare('SELECT * FROM accounts WHERE id=?').bind(id).first<Record<string,unknown>>();if(!row)response=json({ok:false,error:'账号不存在'},404);else if(action==='reset'){await env.DB.prepare("INSERT INTO account_health(account_id,status,consecutive_failures,open_until,last_error) VALUES(?,'unknown',0,0,'') ON CONFLICT(account_id) DO UPDATE SET status='unknown',consecutive_failures=0,open_until=0,last_error=''").bind(id).run();response=json({ok:true,message:'已重置，可立即重试',health:await accountHealth(env.DB,id)});}else{const acc=rowToAccount(row),started=Date.now();try{await withTimeout(testMailboxConnection(acc),acc.timeout_seconds);await recordAccountResult(env.DB,acc,true,Date.now()-started,0);response=json({ok:true,message:'连接正常',elapsed_ms:Date.now()-started,health:await accountHealth(env.DB,id)});}catch(e){const error=e instanceof Error&&e.message==='连接超时'?'连接超时':'连接失败';await recordAccountResult(env.DB,acc,false,Date.now()-started,0,error);response=json({ok:false,error,message:error,elapsed_ms:Date.now()-started,health:await accountHealth(env.DB,id)},400);}}}
    } else if(req.method==='GET'&&u.pathname==='/api/admin/records'){
      if(!await verifyAdmin(env.DB,bearer(req),env.ADMIN_PASSWORD)) response=json({ok:false,error:'未授权'},401);
      else response=json({ok:true,...await getViewRecordsPage(env.DB,Number(u.searchParams.get('page')||1),10,u.searchParams.get('q')||'')});
    } else if(req.method==='DELETE'&&u.pathname==='/api/admin/records'){
      if(!await verifyAdmin(env.DB,bearer(req),env.ADMIN_PASSWORD)) response=json({ok:false,error:'未授权'},401);
      else { const email=validateTarget(u.searchParams.get('email')||''); const del=await env.DB.prepare('DELETE FROM view_logs WHERE email=?').bind(email).run(); response=json({ok:true,deleted:Number(del.meta.changes)||0}); }
    } else if(req.method==='DELETE'&&u.pathname==='/api/admin/records/all'){
      if(!await verifyAdmin(env.DB,bearer(req),env.ADMIN_PASSWORD)) response=json({ok:false,error:'未授权'},401);
      else { const del=await env.DB.prepare('DELETE FROM view_logs').run(); response=json({ok:true,deleted:Number(del.meta.changes)||0}); }
    } else if(req.method==='GET'&&u.pathname==='/api/admin/statistics'){
      if(!await verifyAdmin(env.DB,bearer(req),env.ADMIN_PASSWORD)) response=json({ok:false,error:'未授权'},401);
      else response=json({ok:true,stats:await getViewStats(env.DB)});
    } else if(req.method==='POST'&&u.pathname==='/api/admin/password'){
      if(!await verifyAdmin(env.DB,bearer(req),env.ADMIN_PASSWORD)) response=json({ok:false,error:'未授权'},401);
      else {
        const body=await req.json<{current_password?:string;new_password?:string}>();
        const current=String(body.current_password??''); const next=String(body.new_password??'');
        if(!await verifyAdmin(env.DB,current,env.ADMIN_PASSWORD)) throw new Error('当前管理员密码不正确');
        if(next.length<6) throw new Error('新密码至少 6 位');
        await setAdminPassword(env.DB,next);
        response=json({ok:true,message:'管理员密码已更新'});
      }
    } else response=json({ok:false,error:'Not found'},404);
  } catch(e){
    const msg=e instanceof Error?e.message:'请求失败';
    const safe=msg.includes('额度')||msg.includes('有效邮箱')||msg.includes('格式')||msg.includes('密码')||msg.includes('授权码')||msg.includes('IMAP')?msg:'邮箱连接或读取失败';
    response=json({ok:false,error:safe},msg.includes('有效邮箱')||msg.includes('格式')||msg.includes('密码')||msg.includes('授权码')?400:msg.includes('额度')?429:502);
  }
  const finalResponse=response!;const h=new Headers(finalResponse.headers);const hdrs=(u.pathname==='/admin'||u.pathname==='/admin.js')?adminPageHeaders:securityHeaders;for(const [k,v] of Object.entries(hdrs))h.set(k,v);return new Response(finalResponse.body,{status:finalResponse.status,headers:h});
}} satisfies ExportedHandler<Env>;

const INDEX_HTML=`<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"><title>邮箱接码</title><link rel="stylesheet" href="/app.css?v=6">
</head><body>
  <main class="container public-page">
    <h1>邮箱查看工具</h1>
    <p class="hint">输入要查询的收件邮箱。首次显示当前邮件后，将自动检查新邮件。</p>

    <form id="fetch-form" class="card query-card">
      <label for="email">目标邮箱</label>
      <input id="email" type="email" placeholder="example@gmail.com" required />
      <button id="fetch-button" type="submit">查询邮件</button>
    </form>

    <section id="result" class="card hidden" aria-live="polite"></section>
  </main>

  <script src="/app.js?v=6"></script>
</body></html>`;

const CSS=`:root {
  --bg: #f3f6fb;
  --card: #ffffff;
  --text: #1e293b;
  --primary: #2563eb;
  --error: #dc2626;
  --ok: #16a34a;
}

* { box-sizing: border-box; }
body {
  margin: 0;
  font-family: "Microsoft YaHei", "PingFang SC", "Segoe UI", sans-serif;
  font-size: 15px;
  line-height: 1.45;
  -webkit-font-smoothing: antialiased;
  -moz-osx-font-smoothing: grayscale;
  text-rendering: optimizeLegibility;
  color: var(--text);
  background: linear-gradient(180deg, #eef3ff 0%, var(--bg) 100%);
}

.container {
  max-width: 720px;
  margin: 22px auto;
  padding: 0 16px;
}

.container.wide { max-width: 860px; }

.card {
  background: var(--card);
  border-radius: 12px;
  padding: 12px;
  box-shadow: 0 6px 16px rgba(30, 41, 59, 0.08);
  margin: 8px 0;
}

label {
  display: block;
  margin-bottom: 6px;
  font-weight: 600;
}

input, button, select {
  width: 100%;
  padding: 9px 11px;
  border: 1px solid #cbd5e1;
  border-radius: 8px;
  margin-bottom: 8px;
}

button {
  background: var(--primary);
  color: white;
  border: none;
  font-weight: 600;
  cursor: pointer;
}

button:hover { opacity: 0.95; }
button:disabled { opacity: 0.62; cursor: not-allowed; }
input:focus, select:focus, button:focus-visible { outline: 3px solid rgba(37, 99, 235, 0.2); outline-offset: 1px; }
button.danger { background: var(--error); margin-top: 8px; }
select { background: #fff; }
.account-item { border: 1px solid #dbe3ef; border-radius: 8px; padding: 10px; margin: 10px 0; background: #f8fbff; }
.account-item > summary { cursor: pointer; display: flex; justify-content: space-between; gap: 12px; }
.account-item > summary span { color: #64748b; font-size: 13px; }
.account-form { margin-top: 12px; }
.custom-imap { display: grid; grid-template-columns: 1fr 120px 80px; gap: 8px; align-items: end; }
.custom-imap label { grid-row: 1; }

h1 { margin: 0 0 6px; line-height: 1.2; }
h2, h3 { margin: 8px 0; line-height: 1.25; }
.hint { color: #334155; }
.error { color: var(--error); }
.success { color: var(--ok); }
.hidden { display: none; }
.footer-link a { color: var(--primary); }
ul { margin: 8px 0 0; padding-left: 18px; }
li { margin: 6px 0; }

.mail-item {
  border: 1px solid #dbe3ef;
  border-radius: 8px;
  padding: 8px 10px;
  margin: 8px 0;
  background: #f8fbff;
}

.mail-item summary {
  cursor: pointer;
  list-style: none;
}

.mail-item summary::-webkit-details-marker { display: none; }

.mail-body pre {
  white-space: pre-line;
  word-break: break-word;
  background: #ffffff;
  border: 1px solid #e2e8f0;
  border-radius: 6px;
  padding: 10px;
  margin-top: 8px;
  max-height: 300px;
  overflow: auto;
  font-family: "Microsoft YaHei", "PingFang SC", sans-serif;
  font-size: 15px;
  line-height: 1.45;
  letter-spacing: 0;
  color: #0f172a;
}

@media (max-width: 640px) {
  body {
    font-size: 14px;
    line-height: 1.4;
  }

  .container {
    margin: 10px auto;
    padding: 0 10px;
  }

  .card {
    border-radius: 10px;
    padding: 10px;
    margin: 6px 0;
  }

  h1 {
    font-size: 28px;
    margin-bottom: 4px;
  }

  h2 {
    font-size: 21px;
  }

  .hint {
    font-size: 15px;
  }

  label {
    font-size: 16px;
    margin-bottom: 4px;
  }

  input,
  button,
  select {
    font-size: 16px;
    padding: 10px;
    margin-bottom: 6px;
  }

  .account-item > summary { display: block; }
  .account-item > summary span { display: block; margin-top: 4px; }
  .custom-imap { grid-template-columns: 1fr; }
  .custom-imap label { grid-row: auto; }

  .mail-item {
    padding: 8px;
    margin: 6px 0;
  }

  .mail-item summary div {
    line-height: 1.35;
  }

  .mail-body pre {
    max-height: 220px;
    font-size: 16px;
    line-height: 1.4;
    padding: 8px;
  }
}
.blacklist { list-style: none; padding-left: 0; margin: 12px 0 0; }
.blacklist li { display: flex; justify-content: space-between; align-items: center; gap: 12px;
  background: #f8fbff; border: 1px solid #dbe3ef; border-radius: 8px; padding: 8px 10px; margin: 6px 0; }
.blacklist li span { word-break: break-all; }
.blacklist li form { margin: 0; }
.blacklist .btn-sm { width: auto; padding: 5px 14px; margin: 0; font-size: 13px; }
@media (max-width: 640px) { .blacklist .btn-sm { font-size: 16px; padding: 6px 16px; } }

.bl-msg { min-height: 1.4em; margin: 6px 0; font-size: 14px; }
.bl-msg.ok { color: #16a34a; }
.bl-msg.error { color: #dc2626; }


/* Motion polish: feedback without changing the existing visual language */
@keyframes fade-slide-in { from { opacity: 0; transform: translateY(7px); } to { opacity: 1; transform: translateY(0); } }
@keyframes soft-pulse { 0%,100% { opacity: .58; transform: scale(.92); } 50% { opacity: 1; transform: scale(1); } }
@keyframes success-pop { 0% { opacity: 0; transform: translateY(-4px) scale(.98); } 100% { opacity: 1; transform: none; } }

.card { animation: fade-slide-in .28s ease-out both; }
button { transition: transform .15s ease, box-shadow .2s ease, opacity .2s ease, background-color .2s ease; }
button:hover:not(:disabled) { opacity: 1; transform: translateY(-1px); box-shadow: 0 5px 12px rgba(37, 99, 235, .18); }
button:active:not(:disabled) { transform: translateY(0) scale(.985); box-shadow: none; }
input, select { transition: border-color .18s ease, box-shadow .18s ease, background-color .18s ease; }
input:focus, select:focus { border-color: #60a5fa; box-shadow: 0 0 0 3px rgba(37,99,235,.12); }
.account-item, .mail-item { transition: border-color .2s ease, box-shadow .2s ease, background-color .2s ease; }
.account-item[open], .mail-item[open] { border-color: #b9cdf3; box-shadow: 0 4px 12px rgba(30,41,59,.06); }
.account-item > summary, .mail-item > summary { transition: color .18s ease; }
.account-item > summary:hover, .mail-item > summary:hover { color: var(--primary); }
.account-item[open] > form, .mail-item[open] > .mail-body { animation: fade-slide-in .22s ease-out both; }
.result-enter, .list-item-enter { animation: fade-slide-in .3s ease-out both; }
.status-live::before { content: ''; display: inline-block; width: 7px; height: 7px; margin-right: 7px; border-radius: 50%; background: var(--primary); animation: soft-pulse 1.15s ease-in-out infinite; vertical-align: 1px; }
.status-success { color: var(--ok); animation: success-pop .25s ease-out both; }
.status-error { color: var(--error); animation: success-pop .25s ease-out both; }
.form-pending { opacity: .88; }
.form-pending button[type="submit"] { position: relative; }
.feedback-pop { animation: success-pop .25s ease-out both; }
.blacklist li.removing { opacity: 0; transform: translateX(12px); transition: opacity .2s ease, transform .2s ease; }
.blacklist li { transition: opacity .2s ease, transform .2s ease, border-color .2s ease; }

@media (prefers-reduced-motion: reduce) {
  *, *::before, *::after { animation-duration: .01ms !important; animation-iteration-count: 1 !important; scroll-behavior: auto !important; transition-duration: .01ms !important; }
}


/* UI layout refinement v4 — existing color palette intentionally unchanged */
body { min-height: 100vh; min-height: 100dvh; }
.container { width: 100%; }
.container > h1 { letter-spacing: -.025em; }
.container > .hint:first-of-type { margin: 0 0 16px; max-width: 680px; }
.card { border: 1px solid rgba(203, 213, 225, .56); }
.grid { display: grid; grid-template-columns: minmax(140px, .34fr) minmax(0, 1fr); column-gap: 16px; align-items: center; }
.grid > h2, .grid > .hint, .grid > .custom-imap, .grid > button, .grid > input[type="hidden"] { grid-column: 1 / -1; }
.grid > label { margin: 0 0 8px; align-self: center; }
.grid > input:not([type="hidden"]), .grid > select { min-width: 0; }
.grid > input[type="checkbox"] { width: 22px; height: 22px; justify-self: start; padding: 0; }
.card > h2:first-child, .card > details:first-child > summary:first-child { margin-top: 0; }
.card > :last-child { margin-bottom: 0; }
.query-card { padding: 18px; }
.query-card label { margin-bottom: 8px; }
.query-card button { margin-bottom: 0; min-height: 42px; }
#result { padding: 16px; }
#result > h2:first-child { margin-top: 0; }
.mail-item > summary, .account-item > summary { padding: 2px; min-height: 34px; align-items: center; }
.account-item > summary::after, .mail-item > summary::after { content: '›'; flex: 0 0 auto; font-size: 22px; line-height: 1; transform: rotate(90deg); transition: transform .2s ease; }
.account-item[open] > summary::after, .mail-item[open] > summary::after { transform: rotate(-90deg); }
.account-item > summary span { margin-left: auto; }
.account-item .grid { padding-top: 8px; }
.custom-imap { grid-column: 1 / -1; }
.admin-page { padding-bottom: 24px; }
.admin-page > .card, .admin-page > form.card { padding: 16px; margin: 12px 0; }
.admin-page .account-item { padding: 11px 12px; }
.admin-page .footer-link { display: flex; justify-content: center; gap: 8px; margin: 20px 0 4px; }
.blacklist li { min-height: 44px; }
.blacklist .btn-sm { flex: 0 0 auto; }
.login-page { max-width: 440px; padding-top: clamp(32px, 11vh, 100px); }
.login-page .card { padding: 20px; margin-top: 18px; }
.login-page button { margin-bottom: 0; min-height: 42px; }
.login-page .footer-link { text-align: center; }

@media (min-width: 641px) {
  .public-page { margin-top: 42px; }
  .public-page .query-card { display: grid; grid-template-columns: minmax(0, 1fr) 132px; gap: 8px 12px; align-items: center; }
  .public-page .query-card label { grid-column: 1 / -1; margin: 0 0 2px; }
  .public-page .query-card input,
  .public-page .query-card button { height: 44px; min-height: 44px; margin: 0; }
  .public-page .query-card button { width: 100%; }
  .admin-page > h1, .admin-page > .hint:first-of-type { margin-left: 4px; }
}

@media (max-width: 640px) {
  .container > .hint:first-of-type { margin-bottom: 12px; }
  .grid { grid-template-columns: minmax(0, 1fr); gap: 0; }
  .grid > h2, .grid > .hint, .grid > .custom-imap, .grid > button, .grid > input[type="hidden"] { grid-column: 1; }
  .grid > label { margin-top: 4px; }
  .query-card, #result, .admin-page > .card, .admin-page > form.card { padding: 12px; }
  input, button, select { min-height: 44px; }
  input[type="checkbox"] { min-height: 22px; }
  .account-item > summary { display: flex; align-items: flex-start; }
  .account-item > summary > b { min-width: 0; overflow-wrap: anywhere; }
  .account-item > summary span { margin: 2px 8px 0 auto; min-width: 0; overflow-wrap: anywhere; }
  .account-item > summary::after, .mail-item > summary::after { margin-top: 1px; }
  .custom-imap { display: grid; grid-template-columns: minmax(0, 1fr); }
  .blacklist li { align-items: center; }
  .admin-page .footer-link { padding-bottom: max(6px, env(safe-area-inset-bottom)); }
  .login-page { padding-top: 28px; }
}

@media (max-width: 360px) {
  .container { padding-left: 8px; padding-right: 8px; }
  .account-item > summary { flex-wrap: wrap; }
  .account-item > summary span { order: 3; width: 100%; margin-left: 0; }
  .blacklist li { align-items: stretch; flex-direction: column; }
  .blacklist .btn-sm { width: 100%; min-height: 40px; }
}

button.cancel-mode { background: var(--error); }
button.cancel-mode:hover:not(:disabled) { box-shadow: 0 5px 12px rgba(220, 38, 38, .18); }


/* Admin desktop compact layout — colors unchanged */
@media (min-width: 641px) {
  .container.wide.admin-page { max-width: 760px; }
  .admin-page > .card, .admin-page > form.card { padding: 18px 20px; }
  .admin-page .grid { grid-template-columns: 156px minmax(0, 1fr); column-gap: 18px; }
  .admin-page .grid > h2, .admin-page .grid > .hint, .admin-page .grid > .custom-imap,
  .admin-page .grid > input[type="hidden"] { grid-column: 1 / -1; }
  .admin-page .grid > button { grid-column: 2; justify-self: start; width: auto; min-width: 150px; padding-left: 22px; padding-right: 22px; }
  .admin-page .grid > input[type="number"] { width: 180px; justify-self: start; }
  .admin-page .grid > input[type="password"] { width: min(100%, 420px); justify-self: start; }
  .admin-page #blacklist-add-form > input[name="blacklist_entry"] { width: min(100%, 480px); justify-self: start; }
  .admin-page #blacklist-add-form > button { min-width: 150px; }
  .admin-page .account-form > input:not([type="hidden"]):not([type="checkbox"]),
  .admin-page .account-form > select,
  .admin-page section.card > details form.grid > input:not([type="hidden"]):not([type="checkbox"]),
  .admin-page section.card > details form.grid > select { width: min(100%, 480px); justify-self: start; }
  .admin-page .custom-imap { max-width: 640px; }
  .admin-page .account-item > summary { justify-content: flex-start; }
  .admin-page .account-item > summary span { margin-left: 18px; }
  .admin-page .account-item > summary::after { margin-left: auto; }
  .admin-page .blacklist { max-width: 640px; }
  .admin-page .blacklist li { padding-left: 12px; }
}


/* Admin desktop layout v8 — colors unchanged */
@media (min-width: 641px) {
  .container.wide.admin-page { max-width: 900px; }
  .admin-page > .card, .admin-page > form.card { padding: 20px 24px; }
  .admin-page .grid { grid-template-columns: 168px minmax(0, 1fr); column-gap: 20px; }
  .admin-page .grid > button { grid-column: 2; justify-self: end; min-width: 0; width: auto; }
  .admin-page .settings-form > input[type="number"] { width: 180px; }
  .admin-page .settings-form > button { justify-self: start; width: 180px; }
  .admin-page .password-form > input[type="password"] { width: min(100%, 460px); }
  .admin-page .password-form > button { justify-self: end; width: auto; margin-right: calc(100% - min(100%, 460px)); }
  .admin-page #blacklist-add-form > label { align-self: center; }
  .admin-page #blacklist-add-form .blacklist-control { grid-column: 2; display: grid; grid-template-columns: minmax(0, 1fr) auto; gap: 10px; max-width: 600px; }
  .admin-page #blacklist-add-form .blacklist-control input,
  .admin-page #blacklist-add-form .blacklist-control button { width: 100%; margin: 0; }
  .admin-page #blacklist-add-form .blacklist-control button { width: auto; white-space: nowrap; }
  .admin-page .blacklist-list { margin: 14px 0 0 188px; max-width: 600px; }
  .admin-page .blacklist-list .blacklist { max-width: none; }
  .admin-page .blacklist li { min-height: 42px; padding: 6px 8px 6px 12px; margin-bottom: 7px; }
  .admin-page .account-item { margin-bottom: 8px; }
  .admin-page .add-account-item { margin-top: 10px; border-top: 1px solid var(--border); border-radius: 0 0 10px 10px; }
  .admin-page .account-item > summary { min-height: 40px; }
  .admin-page .account-item > summary span { margin-left: 16px; }
}

.records-heading { display:flex; align-items:center; justify-content:space-between; gap:12px; }
.records-heading h2 { margin:0; }
.pagination { display:flex; align-items:center; justify-content:center; gap:12px; margin-top:16px; }
.page-btn { display:inline-flex; align-items:center; justify-content:center; min-height:38px; padding:7px 14px; border:1px solid var(--border); border-radius:8px; text-decoration:none; font-weight:700; transition:transform .16s ease, box-shadow .16s ease, opacity .16s ease; }
.page-btn:hover:not(.disabled) { transform:translateY(-1px); box-shadow:0 4px 10px rgba(30,64,175,.12); }
.page-btn.disabled { opacity:.42; pointer-events:none; }
.page-status { color:var(--muted); font-size:14px; white-space:nowrap; }
@media(max-width:480px){.pagination{gap:8px}.page-btn{padding:7px 10px}.records-heading{align-items:flex-start}}


/* Admin redesign v10 — preserve the existing color palette */
.admin-page > h1 { font-size: clamp(28px, 3vw, 36px); }
.admin-page > .hint:first-of-type { line-height: 1.65; }
.admin-page .card > h2 { font-size: 20px; margin: 0 0 16px; }
.admin-page .account-item > summary { list-style: none; }
.admin-page .account-item > summary::-webkit-details-marker { display: none; }
.admin-page .account-item > summary::marker { content: ''; }

@media (min-width: 721px) {
  .container.wide.admin-page { max-width: 960px; margin-top: 30px; }
  .admin-page > .card, .admin-page > form.card { padding: 24px 28px; margin: 16px 0; }
  .admin-page .account-item { padding: 0; overflow: hidden; margin: 10px 0; }
  .admin-page .account-item > summary { min-height: 58px; padding: 0 18px; gap: 14px; }
  .admin-page .account-item > summary b { flex: 0 0 auto; }
  .admin-page .account-item > summary span { margin-left: 0; }
  .admin-page .account-item > summary::after { margin-left: auto; }
  .admin-page .account-item[open] > summary { border-bottom: 1px solid var(--border); }

  .admin-page .account-form { grid-template-columns: 150px minmax(0, 520px); gap: 12px 20px; padding: 22px 24px 8px; margin: 0; }
  .admin-page .account-form > label { margin: 0; }
  .admin-page .account-form > input:not([type="hidden"]):not([type="checkbox"]),
  .admin-page .account-form > select { width: 100%; max-width: 520px; min-height: 42px; margin: 0; }
  .admin-page .account-form > input[type="checkbox"] { margin: 0; }
  .admin-page .account-form .custom-imap {
    grid-column: 1 / -1; display: grid; grid-template-columns: 150px minmax(0, 280px) 64px 110px 42px 24px;
    gap: 12px 20px; align-items: center; max-width: none; padding: 16px 0 4px; margin-top: 4px;
    border-top: 1px solid var(--border);
  }
  .admin-page .custom-imap label { grid-row: auto; margin: 0; }
  .admin-page .custom-imap input { width: 100%; margin: 0; min-height: 42px; }
  .admin-page .custom-imap input[type="checkbox"] { width: 22px; min-height: 22px; padding: 0; }
  .admin-page .account-form > .account-save { grid-column: 2; justify-self: start; width: auto; min-width: 150px; margin: 8px 0 4px; }
  .admin-page .account-delete-form { display: flex; justify-content: flex-end; margin: 0; padding: 0 24px 20px; }
  .admin-page .account-delete-form .danger { width: auto; min-width: 92px; margin: 0; padding-inline: 20px; }
  .admin-page .add-account-item { margin-top: 12px; border-top: 1px solid #dbe3ef; border-radius: 8px; }

  .admin-page .settings-form { grid-template-columns: 180px 180px; justify-content: start; }
  .admin-page .settings-form > h2 { grid-column: 1 / -1; }
  .admin-page .settings-form > label { grid-column: 1; }
  .admin-page .settings-form > input[type="number"] { grid-column: 2; width: 180px; margin: 0; }
  .admin-page .settings-form > button { grid-column: 2; width: 180px; margin: 4px 0 0; }

  .admin-page #blacklist-add-form { grid-template-columns: 150px minmax(0, 1fr); }
  .admin-page #blacklist-add-form .blacklist-control { max-width: none; }
  .admin-page .blacklist-list { margin-left: 170px; max-width: none; }
  .admin-page .blacklist li { min-height: 46px; }

  .admin-page .password-form { grid-template-columns: 180px minmax(0, 460px); }
  .admin-page .password-form > button { grid-column: 2; justify-self: start; margin-right: 0; }
  .admin-page .records-card { padding-bottom: 20px; }
}

@media (max-width: 720px) {
  .admin-page .account-item { padding: 0; overflow: hidden; }
  .admin-page .account-item > summary { padding: 12px; min-height: 52px; }
  .admin-page .account-item[open] > summary { border-bottom: 1px solid var(--border); }
  .admin-page .account-form { padding: 12px; }
  .admin-page .account-delete-form { padding: 0 12px 12px; }
  .admin-page .account-delete-form .danger { margin: 0; }
  .admin-page .custom-imap { padding-top: 10px; margin-top: 6px; border-top: 1px solid var(--border); }
  .admin-page #blacklist-add-form .blacklist-control { display: grid; grid-template-columns: 1fr; gap: 0; }
  .admin-page .blacklist-list { margin-left: 0; }
}


/* Add-source parity fix v11 */
@media (min-width: 721px) {
  .admin-page .add-account-form { grid-template-columns: 150px minmax(0, 520px); }
  .admin-page .add-account-form > .hint { grid-column: 2; margin: -4px 0 2px; max-width: 520px; }
  .admin-page .account-form .custom-imap {
    display: grid;
    grid-template-columns: 150px minmax(0, 280px) 52px 110px 34px 24px;
    column-gap: 12px;
    row-gap: 0;
  }
  .admin-page .account-form .custom-imap > :nth-child(1) { grid-column: 1; }
  .admin-page .account-form .custom-imap > :nth-child(2) { grid-column: 2; }
  .admin-page .account-form .custom-imap > :nth-child(3) { grid-column: 3; }
  .admin-page .account-form .custom-imap > :nth-child(4) { grid-column: 4; }
  .admin-page .account-form .custom-imap > :nth-child(5) { grid-column: 5; }
  .admin-page .account-form .custom-imap > :nth-child(6) { grid-column: 6; }
  .admin-page .account-form .custom-imap > * { grid-row: 1; align-self: center; }
  .admin-page .add-account-form > .account-save { grid-column: 2; justify-self: start; width: auto; min-width: 150px; margin: 8px 0 4px; }
}


/* Admin typography v12 — colors unchanged */
.admin-page { font-size: 14px; }
.admin-page > h1 { font-size: 28px; line-height: 1.25; font-weight: 700; }
.admin-page > .hint:first-of-type { font-size: 14px; line-height: 1.6; font-weight: 400; }
.admin-page .card > h2,
.admin-page form.card > h2,
.admin-page .records-heading h2 { font-size: 20px; line-height: 1.4; font-weight: 650; }
.admin-page .account-item > summary b { font-size: 16px; line-height: 1.5; font-weight: 600; }
.admin-page .account-item > summary span { font-size: 14px; line-height: 1.45; font-weight: 400; }
.admin-page label { font-size: 14px; line-height: 1.45; font-weight: 600; }
.admin-page input,
.admin-page select,
.admin-page button { font-size: 14px; line-height: 1.4; }
.admin-page button { font-weight: 600; }
.admin-page .hint,
.admin-page .bl-msg,
.admin-page .page-status { font-size: 14px; line-height: 1.55; font-weight: 400; }
.admin-page .add-account-form > .hint { font-size: 13px; line-height: 1.55; }
.admin-page .blacklist li span { font-size: 14px; line-height: 1.45; }
.admin-page .btn-sm { font-size: 13px; }
@media (max-width: 720px) {
  .admin-page { font-size: 14px; }
  .admin-page > h1 { font-size: 26px; }
  .admin-page .card > h2,
  .admin-page form.card > h2,
  .admin-page .records-heading h2 { font-size: 19px; }
  .admin-page label,
  .admin-page input,
  .admin-page select,
  .admin-page button,
  .admin-page .hint { font-size: 15px; }
  .admin-page .add-account-form > .hint { font-size: 14px; }
}


/* Query settings compact alignment v13 */
@media (min-width: 721px) {
  .admin-page .settings-form {
    grid-template-columns: max-content 180px;
    column-gap: 24px;
    row-gap: 10px;
    justify-content: start;
    width: 100%;
  }
  .admin-page .settings-form > label { grid-column: 1; }
  .admin-page .settings-form > input[type="number"] { grid-column: 2; width: 180px; }
  .admin-page .settings-form > button { grid-column: 2; width: 180px; }
}
/* Admin navigation synchronized with the reference service. */
.admin-shell{background:#f1f5f9}.admin-sidebar{position:fixed;inset:0 auto 0 0;width:248px;z-index:50;display:flex;flex-direction:column;background:#0f172a;color:#e2e8f0}.admin-brand{padding:25px 22px 19px;border-bottom:1px solid #ffffff1a}.admin-brand strong{display:block;font-size:20px;color:#fff}.admin-brand small{color:#94a3b8}.admin-nav{padding:14px 10px;flex:1}.admin-nav a,.admin-sidebar-footer a{display:flex;align-items:center;min-height:42px;padding:0 13px;margin:3px 0;border-radius:8px;color:#cbd5e1;text-decoration:none;font-weight:600}.admin-nav a:hover,.admin-nav a.active{color:#fff;background:#2563eb}.admin-sidebar-footer{padding:12px 10px 18px;border-top:1px solid #ffffff1a}.admin-page{margin-left:248px!important;width:auto!important;max-width:1180px!important;padding:30px 36px 56px!important}.admin-mobile-header,.admin-menu-toggle,.admin-sidebar-overlay{display:none}.admin-page>section[id],.admin-page>form[id]{display:none}.admin-page>section.admin-section-active{display:block}.admin-page>form.admin-section-active{display:grid}.admin-page>.admin-section-active{animation:admin-section-in .16s ease}@keyframes admin-section-in{from{opacity:.35;transform:translateY(4px)}to{opacity:1;transform:none}}.secondary{background:#64748b}.stats-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px;margin:14px 0}.stat-item{padding:14px;border:1px solid #e2e8f0;border-radius:10px;background:#f8fafc}.stat-item span{display:block;color:#64748b;font-size:13px}.stat-item strong{display:block;margin-top:5px;font-size:24px}.stats-top{list-style:none;padding:0}.stats-top li{display:flex;justify-content:space-between;padding:7px 0;border-bottom:1px solid #eef2f7}.records-tools{display:grid;grid-template-columns:minmax(180px,1fr) auto auto auto;gap:8px;margin:12px 0}.records-tools input,.records-tools button,.records-heading-actions button{margin:0}.records-heading-actions{display:flex;align-items:center;gap:10px}.record-summary-actions{display:flex;align-items:center;gap:10px;margin-left:auto}.records-card .mail-item summary{display:flex;align-items:center;gap:10px}
@media(max-width:767px){.admin-shell{padding-top:58px}.admin-sidebar{width:min(86vw,360px);transform:translateX(-105%);transition:.22s}.admin-menu-open .admin-sidebar{transform:none}.admin-sidebar-overlay{display:block;position:fixed;inset:0;z-index:40;background:#0f172a7a;opacity:0;visibility:hidden}.admin-menu-open .admin-sidebar-overlay{opacity:1;visibility:visible}.admin-menu-toggle{display:flex;position:fixed;z-index:70;top:10px;right:14px;width:44px;height:44px;margin:0;padding:11px;flex-direction:column;justify-content:space-around}.admin-menu-toggle span{height:2px;background:#fff}.admin-mobile-header{display:flex;position:fixed;z-index:35;inset:0 0 auto;height:58px;align-items:center;padding-left:16px;background:#fff;border-bottom:1px solid #e2e8f0}.admin-page{margin-left:0!important;max-width:none!important;padding:20px 18px 44px!important}.stats-grid{grid-template-columns:1fr 1fr}.records-tools{grid-template-columns:1fr 1fr}.records-tools input{grid-column:1/-1}}
`;

const JS=`const form=document.getElementById('q'),emailInput=document.getElementById('email'),result=document.getElementById('result'),go=document.getElementById('go');
let timer=null,controller=null,running=false,runId=0;
const esc=v=>String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const ids=d=>new Set((d.emails||[]).map(x=>String(x.id||x.date+'|'+x.subject)));
function delay(ms,signal){return new Promise((ok,no)=>{timer=setTimeout(ok,ms);signal.addEventListener('abort',()=>{clearTimeout(timer);no(new DOMException('Cancelled','AbortError'));},{once:true});});}
function status(text,live=true){let el=document.getElementById('auto-check-status');if(!el){el=document.createElement('p');el.id='auto-check-status';const h=result.querySelector('h2');h?h.after(el):result.prepend(el);}el.className='hint '+(live?'status-live':'');el.textContent=text;}
function render(data,text){const emails=data.emails||[];result.hidden=false;if(!emails.length){result.innerHTML='<h2>邮件列表</h2><p class="empty-public">没有查到邮件</p>';if(text)status(text);return;}result.innerHTML='<h2>邮件列表（'+emails.length+'）</h2>'+emails.map((m,i)=>'<details class="public-mail" '+(i===0?'open':'')+'><summary><div><b>'+esc(m.subject||'(无主题)')+'</b></div><div class="hint">发件人: '+esc(m.from||'')+'</div><div class="hint">时间: '+esc(m.date||'')+'</div><div class="hint">预览: '+esc(m.preview||'(无内容)')+'</div>'+(m.codes&&m.codes.length?'<div class="verification-codes"><span class="code-label">验证码</span> '+m.codes.map(c=>'<code>'+esc(c)+'</code>').join(' ')+'</div>':'')+'</summary><div class="mail-body"><pre>'+esc(m.body||m.preview||'(空正文)')+'</pre></div></details>').join('');if(text)status(text);}
async function fetchMail(email,refresh,signal){const headers={'content-type':'application/json'},share=document.getElementById('share-token')?.value||'';if(refresh&&localStorage.getItem('pt'))headers['x-poll-token']=localStorage.getItem('pt');const res=await fetch('/api/fetch-emails'+(refresh?'?refresh=1':''),{method:'POST',headers,body:JSON.stringify({email,share_token:share,refresh}),signal});const d=await res.json();if(!res.ok||!d.ok)throw new Error(d.error||'查询失败');if(d.poll_token)localStorage.setItem('pt',d.poll_token);return d;}
function stop(cancelled){runId++;if(controller)controller.abort();clearTimeout(timer);controller=null;running=false;go.textContent='查询邮件';go.classList.remove('cancel-mode');go.disabled=false;if(cancelled){status('已取消',false);emailInput.focus();}}
form.addEventListener('submit',async e=>{e.preventDefault();if(running){stop(true);return;}const email=emailInput.value.trim();if(!email)return;const id=++runId;controller=new AbortController();running=true;go.textContent='取消获取';go.classList.add('cancel-mode');result.hidden=false;result.innerHTML='<p class="hint status-live">正在实时查询邮箱...</p>';localStorage.removeItem('pt');try{let data=await fetchMail(email,false,controller.signal);if(id!==runId)return;const initial=ids(data),began=Date.now();render(data,'正在自动检查新邮件，最长 60 秒…');while(Date.now()-began<60000){await delay(3000,controller.signal);if(id!==runId)return;data=await fetchMail(email,true,controller.signal);if([...ids(data)].some(x=>!initial.has(x))){render(data,'已自动获取到新邮件');return;}status('正在自动检查新邮件…已检查 '+Math.min(60,Math.round((Date.now()-began)/1000))+' 秒');}status('60 秒内暂未发现新邮件，可再次点击查询继续检查',false);}catch(e){if(e.name!=='AbortError'&&id===runId){result.innerHTML='<p class="msg err">'+esc(e.message)+'</p>';}}finally{if(id===runId)stop(false);}});if(document.getElementById('share-token')?.value)form.requestSubmit();`;

const ADMIN_HTML=`<!doctype html><html lang="zh-CN"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>邮箱源管理</title><link rel="stylesheet" href="/app.css?v=8"></head><body><main id="adminRoot" class="container login-page"><h1>管理员登录</h1><form id="loginForm" class="card"><label>管理员密码</label><input id="pw" name="password" type="password" required><button type="submit">登录</button><p id="loginErr" class="error"></p></form><p class="footer-link"><a href="/">返回接码页</a></p></main><script src="/admin.js?v=8"></script></body></html>`;

const ADMIN_JS=`const $=s=>document.querySelector(s),esc=v=>String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));let TOKEN=sessionStorage.getItem('adminToken')||'',DATA={accounts:[],settings:{},blacklist:[],records:[],recordsMeta:{page:1,pages:1,total:0}},REC_PAGE=1;
async function api(path,opt={}){const r=await fetch(path,{...opt,headers:{authorization:'Bearer '+TOKEN,'content-type':'application/json',...(opt.headers||{})}});const d=await r.json();if(r.status===401){sessionStorage.removeItem('adminToken');showLogin();throw new Error('登录已失效');}if(!r.ok||!d.ok)throw new Error(d.error||'操作失败');return d;}
function msg(text,error=false){const e=$('#admin-global-msg');if(!e)return;e.textContent=text;e.className='bl-msg feedback-pop '+(error?'error':'ok');clearTimeout(msg.t);msg.t=setTimeout(()=>{e.textContent='';e.className='bl-msg'},6000)}
function showLogin(){const r=$('#adminRoot');r.className='container login-page';r.innerHTML='<h1>管理员登录</h1><form id="loginForm" class="card"><label>管理员密码</label><input id="pw" name="password" type="password" required><button type="submit">登录</button><p id="loginErr" class="error"></p></form><p class="footer-link"><a href="/">返回接码页</a></p>';$('#loginForm').onsubmit=login;}
async function login(e){e.preventDefault();const b=e.submitter||e.currentTarget.querySelector('button[type="submit"]'),input=$('#pw'),p=input.value,err=$('#loginErr');b.disabled=true;b.textContent='登录中…';err.textContent='';try{TOKEN=p;await api('/api/admin/status',{method:'GET'});sessionStorage.setItem('adminToken',p);await showAdmin();}catch(x){TOKEN='';sessionStorage.removeItem('adminToken');showLogin();const loginErr=$('#loginErr');if(loginErr)loginErr.textContent=x&&x.message?x.message:'登录失败，请重试';const pw=$('#pw');if(pw){pw.focus();pw.select();}}finally{if(document.contains(b)){b.disabled=false;b.textContent='登录'}}}
function shell(){return '<button class="admin-menu-toggle" id="menuToggle" type="button" aria-label="打开菜单" aria-expanded="false"><span></span><span></span><span></span></button><div class="admin-sidebar-overlay" id="menuOverlay"></div><aside class="admin-sidebar"><div class="admin-brand"><strong>邮箱管理</strong><small>管理控制台</small></div><nav class="admin-nav"><a href="#query-stats">查询统计</a><a href="#sources-card">邮箱源管理</a><a href="#settingsForm">查询设置</a><a href="#blacklist-section">黑名单</a><a href="#passwordForm">修改密码</a><a href="#view-records">查看记录</a></nav><div class="admin-sidebar-footer"><a href="/">回到接码页</a><a href="#" id="logout">退出登录</a></div></aside><header class="admin-mobile-header"><b>邮箱管理</b></header><p id="admin-global-msg" class="bl-msg"></p><section class="card stats-card" id="query-stats"><div class="records-heading"><h2>查询统计</h2><button type="button" class="secondary" id="statsRefresh">刷新</button></div><div class="stats-grid"><div class="stat-item"><span>今日查询</span><strong id="statToday">0</strong></div><div class="stat-item"><span>今日邮箱</span><strong id="statTodayUnique">0</strong></div><div class="stat-item"><span>累计查询</span><strong id="statTotal">0</strong></div><div class="stat-item"><span>累计邮箱</span><strong id="statTotalUnique">0</strong></div></div><h3>常用邮箱</h3><ol class="stats-top" id="statsTop"></ol></section><section class="card" id="sources-card"><h2>已配置邮箱源</h2><div id="sourcesList"></div>'+accountForm(null)+'</section><form id="settingsForm" class="card grid settings-form"><h2>查询设置</h2><label>搜索最近天数</label><input name="search_since_days" type="number" min="1" max="30"><label>每个邮箱最多读取</label><input name="max_emails" type="number" min="1" max="200"><button type="submit">保存查询设置</button><p class="hint" style="grid-column:1/-1">每日总查询上限 2000 次，单 IP 20 次（CF 免费层保护）。</p></form><section class="card" id="blacklist-section"><h2>黑名单邮箱</h2><p class="hint">可填写完整邮箱或 @域名。</p><form id="blacklistForm" class="grid"><label>邮箱 / @域名</label><div class="blacklist-control"><input name="entry" required><button type="submit">加入黑名单</button></div></form><div id="bl-list" class="blacklist-list"></div></section><form id="passwordForm" class="card grid password-form"><h2>修改管理员密码</h2><label>当前密码</label><input name="current_password" type="password" required><label>新密码（至少 6 位）</label><input name="new_password" type="password" required><label>确认新密码</label><input name="confirm_password" type="password" required><button type="submit">更新管理员密码</button></form><section class="card records-card" id="view-records"><div class="records-heading"><h2>查看记录</h2><div class="records-heading-actions"><span class="hint" id="recordsTotal"></span><button type="button" class="secondary" id="recordsRefresh">刷新</button></div></div><form class="records-tools" id="recordsSearch"><input name="q" placeholder="搜索邮箱"><button type="submit">搜索</button><button type="button" class="secondary" id="recordsReset">重置</button><button type="button" class="danger" id="recordsClear">清空全部</button></form><div id="recordsList"></div><nav class="pagination"></nav></section>';}
const PROVIDERS={gmail:['Gmail','imap.gmail.com','example@gmail.com'],qq:['QQ邮箱','imap.qq.com','123456@qq.com'],outlook:['Outlook / Hotmail','outlook.office365.com','example@outlook.com'],icloud:['iCloud Mail','imap.mail.me.com','example@icloud.com'],netease163:['网易163邮箱','imap.163.com','example@163.com'],netease126:['网易126邮箱','imap.126.com','example@126.com'],sina:['新浪邮箱','imap.sina.com','example@sina.com'],yahoo:['Yahoo Mail','imap.mail.yahoo.com','example@yahoo.com'],zoho:['Zoho Mail','imap.zoho.com','example@zohomail.com']};
function accountForm(a){const add=!a,id=add?'newAccount':'acc-'+esc(a.id),options=Object.entries(PROVIDERS).map(([v,p])=>'<option value="'+v+'">'+p[0]+'</option>').join('')+'<option value="custom">自定义 IMAP</option>';return '<details class="account-item '+(add?'add-account-item':'')+'" id="'+id+'"><summary><b>'+(add?'添加邮箱源':esc(a.account_name))+'</b>'+(add?'':'<span>'+esc(a.imap_user)+' · '+(a.enabled?'已启用':'已停用')+'</span>')+'</summary><form class="grid account-form '+(add?'add-account-form':'')+'" data-id="'+(add?'':esc(a.id))+'"><label>类型</label><select name="provider" data-provider-select>'+options+'</select><label>名称</label><input name="account_name" required><label>邮箱账号</label><input name="imap_user" type="email" required><label>授权码 / App Password</label><input name="imap_password" type="password" placeholder="'+(add?'':'留空表示不修改')+'" '+(add?'required':'')+' autocomplete="new-password"><label>邮箱文件夹</label><input name="mailbox" required><label>启用</label><input name="enabled" type="checkbox"><div class="custom-imap"><label>IMAP 地址</label><input name="imap_host"><label>端口</label><input name="imap_port" type="number"><label>SSL</label><input name="use_ssl" type="checkbox"></div><button class="account-save" type="submit">'+(add?'添加邮箱源':'保存邮箱源')+'</button></form>'+(add?'':'<button class="danger account-delete" data-id="'+esc(a.id)+'">删除</button>')+'</details>';}
const baseShell=shell;shell=()=>baseShell().replace('<a href="#blacklist-section">黑名单</a>','<a href="#code-rules">验证码规则</a><a href="#source-performance">邮箱源性能</a><a href="#share-links">临时查询链接</a><a href="#blacklist-section">黑名单</a>').replace('</form><section class="card" id="blacklist-section">','</form><section class="card" id="code-rules"><h2>验证码识别规则</h2><form id="codeRulesForm" class="grid"><label>关键词（每行一个）</label><textarea name="keywords" rows="8"></textarea><label>最短长度</label><input name="min_length" type="number" min="3" max="12"><label>最长长度</label><input name="max_length" type="number" min="3" max="12"><label><input name="allow_alphanumeric" type="checkbox"> 允许字母数字组合</label><button type="submit">保存识别规则</button></form><div class="rule-tester"><input id="ruleSubject" placeholder="测试邮件主题"><textarea id="ruleBody" rows="4" placeholder="粘贴邮件正文"></textarea><button type="button" class="secondary" id="ruleTest">测试识别</button><p class="hint" id="ruleResult"></p></div></section><section class="card" id="source-performance"><div class="records-heading"><h2>邮箱源性能</h2><button type="button" class="secondary" id="perfRefresh">刷新</button></div><div id="perfList"><p class="hint">点击刷新加载性能数据</p></div></section><section class="card" id="share-links"><h2>临时查询链接</h2><form id="shareForm" class="grid"><label>目标邮箱</label><input name="email" type="email" required><label>有效分钟</label><input name="minutes" type="number" min="1" max="10080" value="60"><label>最多使用次数</label><input name="max_uses" type="number" min="1" max="1000" value="1"><button type="submit">创建临时链接</button></form><div id="shareResult" class="hint"></div><h3>已创建链接</h3><ul class="blacklist" id="shareList"></ul></section><section class="card" id="blacklist-section">');
const baseAccountForm=accountForm;accountForm=a=>baseAccountForm(a).replace('<label>启用</label>','<label>优先级（小值先查）</label><input name="priority" type="number" min="1" max="999"><label>超时秒数</label><input name="timeout_seconds" type="number" min="3" max="60"><label>启用</label>').replace('</form>'+(a?'<button class="danger account-delete"':'') ,(a?'<div class="account-actions"><button type="button" class="secondary account-test" data-id="'+esc(a.id)+'">测试连接</button><button type="button" class="secondary account-reset" data-id="'+esc(a.id)+'">立即重试</button></div><p class="health-detail" data-health="'+esc(a.id)+'"></p></form><button class="danger account-delete"':'</form>'));
function fillAccount(form,a){const d=a||{provider:'qq',account_name:'QQ邮箱',imap_user:'',mailbox:'INBOX',enabled:true,imap_host:'imap.qq.com',imap_port:993,use_ssl:true,priority:100,timeout_seconds:12};for(const [k,v] of Object.entries(d)){const x=form.elements[k];if(x){if(x.type==='checkbox')x.checked=!!v;else x.value=v??''}}syncProvider(form.elements.provider,!!a)}
function syncProvider(sel,editing=false){const f=sel.form,pre=PROVIDERS[sel.value];if(pre){if(!editing&&!f.dataset.id)f.elements.account_name.value=pre[0];f.elements.imap_host.value=pre[1];f.elements.imap_port.value=993;f.elements.use_ssl.checked=true;f.elements.imap_user.placeholder=pre[2]}const custom=sel.value==='custom';f.elements.imap_host.readOnly=!custom;f.elements.imap_port.readOnly=!custom;f.elements.use_ssl.disabled=!custom;}
async function showAdmin(){document.body.className='admin-shell';const root=$('#adminRoot');root.className='container wide admin-page';root.innerHTML=shell();bind();bindModules();await loadAll();showSection(location.hash.slice(1)||'query-stats',false);}
async function loadAll(){const [st,bl,rec]=await Promise.all([api('/api/admin/status'),api('/api/admin/blacklist'),api('/api/admin/records?page=1')]);DATA={accounts:st.accounts,settings:st.settings,blacklist:bl.entries.map(x=>x.entry),records:rec.records,recordsMeta:{page:rec.page,pages:rec.pages,total:rec.total}};renderSources();$('#settingsForm').elements.search_since_days.value=st.settings.search_since_days;$('#settingsForm').elements.max_emails.value=st.settings.max_emails;renderBlacklist();renderRecords(1);}
function renderSources(){const box=$('#sourcesList');box.innerHTML=DATA.accounts.length?DATA.accounts.map(accountForm).join(''):'<p class="hint">尚未配置邮箱源</p>';box.querySelectorAll('form').forEach(f=>{const a=DATA.accounts.find(x=>x.id===f.dataset.id);fillAccount(f,a);f.onsubmit=saveAccount;f.elements.provider.onchange=()=>syncProvider(f.elements.provider,true)});box.querySelectorAll('.account-delete').forEach(b=>b.onclick=deleteAccount);const nf=$('#newAccount form');fillAccount(nf,null);nf.onsubmit=saveAccount;nf.elements.provider.onchange=()=>syncProvider(nf.elements.provider,false)}
async function saveAccount(e){e.preventDefault();const f=e.currentTarget,b=e.submitter,fd=new FormData(f),id=f.dataset.id||crypto.randomUUID();const account={id};for(const k of ['provider','account_name','imap_user','imap_password','mailbox','imap_host'])account[k]=String(fd.get(k)||'');account.imap_port=Number(fd.get('imap_port'));account.enabled=fd.has('enabled');account.use_ssl=f.elements.use_ssl.checked;b.disabled=true;b.textContent='保存中…';try{await api('/api/admin/accounts',{method:'POST',body:JSON.stringify({account})});msg(f.dataset.id?'邮箱源已保存':'邮箱源已添加');const st=await api('/api/admin/status');DATA.accounts=st.accounts;renderSources()}catch(x){msg(x.message,true)}finally{if(document.contains(b)){b.disabled=false;b.textContent=f.dataset.id?'保存邮箱源':'添加邮箱源'}}}
async function deleteAccount(e){const b=e.currentTarget;if(!confirm('确定删除这个邮箱源？'))return;b.disabled=true;b.textContent='处理中…';try{await api('/api/admin/accounts?id='+encodeURIComponent(b.dataset.id),{method:'DELETE'});DATA.accounts=DATA.accounts.filter(x=>x.id!==b.dataset.id);renderSources();msg('邮箱源已删除')}catch(x){msg(x.message,true)}}
function renderBlacklist(){$('#bl-list').innerHTML=DATA.blacklist.length?'<ul class="blacklist">'+DATA.blacklist.map(x=>'<li><span>'+esc(x)+'</span><button class="danger btn-sm bl-remove" data-entry="'+esc(x)+'">移出</button></li>').join('')+'</ul>':'<p class="hint">暂无黑名单</p>';document.querySelectorAll('.bl-remove').forEach(b=>b.onclick=removeBlacklist)}
async function removeBlacklist(e){const b=e.currentTarget;if(!confirm('确定移出黑名单？'))return;b.disabled=true;b.textContent='移出中…';try{await api('/api/admin/blacklist?entry='+encodeURIComponent(b.dataset.entry),{method:'DELETE'});DATA.blacklist=DATA.blacklist.filter(x=>x!==b.dataset.entry);renderBlacklist();msg('已移出黑名单')}catch(x){msg(x.message,true)}}
let RECORDS_LOADING=false;
async function renderRecords(page,quiet=false){if(RECORDS_LOADING)return;RECORDS_LOADING=true;const q=$('#recordsSearch')?.elements.q.value||'';try{const rec=await api('/api/admin/records?page='+encodeURIComponent(page)+'&q='+encodeURIComponent(q));DATA.records=rec.records;DATA.recordsMeta={page:rec.page,pages:rec.pages,total:rec.total};REC_PAGE=rec.page;$('#recordsTotal').textContent='共 '+rec.total+' 个邮箱';$('#recordsList').innerHTML=rec.records.length?rec.records.map(r=>'<details class="mail-item"><summary><b>'+esc(r.email)+'</b><div class="record-summary-actions"><span class="hint">查看 '+r.count+' 次</span><button type="button" class="danger btn-sm record-delete" data-email="'+esc(r.email)+'">删除</button></div></summary><ul>'+r.times.map(t=>'<li>'+esc(t)+'</li>').join('')+'</ul></details>').join(''):'<p class="hint">暂无查看记录</p>';document.querySelectorAll('.record-delete').forEach(b=>b.onclick=deleteRecord);const nav=$('#view-records .pagination');nav.innerHTML='<button class="page-btn" '+(rec.page<=1?'disabled':'')+'>上一页</button><span class="page-status">第 '+rec.page+' / '+rec.pages+' 页</span><button class="page-btn" '+(rec.page>=rec.pages?'disabled':'')+'>下一页</button>';const bs=nav.querySelectorAll('button');bs[0].onclick=()=>renderRecords(rec.page-1);bs[1].onclick=()=>renderRecords(rec.page+1)}catch(x){if(!quiet)msg(x.message,true)}finally{RECORDS_LOADING=false}}
async function deleteRecord(e){if(!confirm('确定删除这条查看记录？'))return;await api('/api/admin/records?email='+encodeURIComponent(e.currentTarget.dataset.email),{method:'DELETE'});await renderRecords(REC_PAGE,true);msg('记录已删除')}
let STATS_LOADING=false;async function loadStats(){if(STATS_LOADING)return;STATS_LOADING=true;try{const x=await api('/api/admin/statistics');const s=x.stats;$('#statToday').textContent=s.today_queries;$('#statTodayUnique').textContent=s.today_unique;$('#statTotal').textContent=s.total_queries;$('#statTotalUnique').textContent=s.total_unique;$('#statsTop').innerHTML=s.top.length?s.top.map(r=>'<li><span>'+esc(r.email)+'</span><b>'+r.count+' 次'+(r.today?' · 今日 '+r.today:'')+'</b></li>').join(''):'<li class="hint">暂无查询数据</li>'}finally{STATS_LOADING=false}}
function showSection(id,update=true){const sections=[...document.querySelectorAll('.admin-nav a')].map(a=>$(a.hash)).filter(Boolean),target=$('#'+id)||sections[0];sections.forEach(s=>s.classList.toggle('admin-section-active',s===target));document.querySelectorAll('.admin-nav a').forEach(a=>a.classList.toggle('active',a.hash==='#'+target.id));document.body.classList.remove('admin-menu-open');if(update)history.replaceState(null,'','#'+target.id);if(target.id==='query-stats')loadStats().catch(x=>msg(x.message,true));if(target.id==='view-records')renderRecords(REC_PAGE,true)}
let MODULE_TIMER;function bindModules(){document.querySelectorAll('.admin-nav a').forEach(a=>a.onclick=e=>{e.preventDefault();showSection(a.hash.slice(1))});$('#menuToggle').onclick=()=>document.body.classList.toggle('admin-menu-open');$('#menuOverlay').onclick=()=>document.body.classList.remove('admin-menu-open');window.onhashchange=()=>showSection(location.hash.slice(1),false);$('#recordsSearch').onsubmit=e=>{e.preventDefault();renderRecords(1)};$('#recordsReset').onclick=()=>{$('#recordsSearch').reset();renderRecords(1)};$('#recordsRefresh').onclick=()=>renderRecords(REC_PAGE);$('#recordsClear').onclick=async()=>{if(!confirm('确定清空全部查看记录？此操作无法撤销。'))return;await api('/api/admin/records/all',{method:'DELETE'});await renderRecords(1,true);msg('全部记录已清空')};$('#statsRefresh').onclick=()=>loadStats().catch(x=>msg(x.message,true));clearInterval(MODULE_TIMER);MODULE_TIMER=setInterval(()=>{const active=document.querySelector('.admin-section-active');if(document.hidden||RECORDS_LOADING||STATS_LOADING)return;if(active?.id==='view-records')renderRecords(REC_PAGE,true);else if(active?.id==='query-stats')loadStats().catch(()=>{})},5000)}
function bind(){$('#logout').onclick=e=>{e.preventDefault();sessionStorage.removeItem('adminToken');TOKEN='';showLogin()};$('#settingsForm').onsubmit=async e=>{e.preventDefault();const b=e.submitter;b.disabled=true;b.textContent='保存中…';try{const f=e.currentTarget;await api('/api/admin/settings',{method:'POST',body:JSON.stringify({search_since_days:f.elements.search_since_days.value,max_emails:f.elements.max_emails.value})});msg('查询设置已保存')}catch(x){msg(x.message,true)}finally{b.disabled=false;b.textContent='保存查询设置'}};$('#blacklistForm').onsubmit=async e=>{e.preventDefault();const f=e.currentTarget,b=e.submitter,entry=f.elements.entry.value.trim();b.disabled=true;b.textContent='添加中…';try{await api('/api/admin/blacklist',{method:'POST',body:JSON.stringify({entry})});DATA.blacklist.unshift(entry);f.reset();renderBlacklist();msg('已加入黑名单')}catch(x){msg(x.message,true)}finally{b.disabled=false;b.textContent='加入黑名单'}};$('#passwordForm').onsubmit=async e=>{e.preventDefault();const f=e.currentTarget,b=e.submitter;if(f.elements.new_password.value!==f.elements.confirm_password.value){msg('两次新密码不一致',true);return}b.disabled=true;b.textContent='保存中…';try{await api('/api/admin/password',{method:'POST',body:JSON.stringify({current_password:f.elements.current_password.value,new_password:f.elements.new_password.value})});TOKEN=f.elements.new_password.value;sessionStorage.setItem('adminToken',TOKEN);f.reset();msg('管理员密码已更新')}catch(x){msg(x.message,true)}finally{b.disabled=false;b.textContent='更新管理员密码'}}}
const baseApi=api;api=(path,opt={})=>{if(path==='/api/admin/accounts'&&opt.body){const body=JSON.parse(opt.body),form=document.querySelector('.account-form[data-id="'+CSS.escape(body.account.id)+'"]')||document.querySelector('#newAccount form');if(form){body.account.priority=Number(form.elements.priority.value);body.account.timeout_seconds=Number(form.elements.timeout_seconds.value);opt={...opt,body:JSON.stringify(body)}}}return baseApi(path,opt)};
function shareLabel(x){return x.state==='active'?'有效':x.state==='expired'?'已过期':x.state==='exhausted'?'已用完':'已撤销'}
async function loadShares(){const d=await api('/api/admin/share-links');$('#shareList').innerHTML=d.links.length?d.links.map(x=>'<li><span><strong>'+esc(x.email)+'</strong><small>'+x.uses+'/'+x.max_uses+' 次 · '+shareLabel(x)+'</small></span><div>'+(x.state==='active'?'<button class="secondary btn-sm share-copy" data-url="'+esc(x.url)+'">复制</button><button class="danger btn-sm share-revoke" data-token="'+esc(x.token)+'">撤销</button>':'')+'<button class="secondary btn-sm share-delete" data-token="'+esc(x.token)+'">删除</button></div></li>').join(''):'<li class="hint">暂无分享链接</li>'}
async function loadPerformance(){const d=await api('/api/admin/account-performance');$('#perfList').innerHTML='<table><thead><tr><th>邮箱源</th><th>优先级</th><th>超时</th><th>最近</th><th>平均</th><th>成功</th><th>失败</th><th>邮件</th></tr></thead><tbody>'+d.performance.map(x=>'<tr><td>'+esc(x.name)+'</td><td>'+x.priority+'</td><td>'+x.timeout+'s</td><td>'+(x.last_ms??'-')+'ms</td><td>'+(x.avg_ms??'-')+'ms</td><td>'+(x.successes||0)+'</td><td>'+(x.failures||0)+'</td><td>'+(x.emails||0)+'</td></tr>').join('')+'</tbody></table>'}
function bindPhase2(){const rules=DATA.settings.code_rules||{};const rf=$('#codeRulesForm');rf.elements.keywords.value=(rules.keywords||[]).join('\\n');rf.elements.min_length.value=rules.min_length||4;rf.elements.max_length.value=rules.max_length||8;rf.elements.allow_alphanumeric.checked=rules.allow_alphanumeric!==false;rf.onsubmit=async e=>{e.preventDefault();const f=e.currentTarget;await api('/api/admin/code-rules',{method:'POST',body:JSON.stringify({keywords:f.elements.keywords.value,min_length:f.elements.min_length.value,max_length:f.elements.max_length.value,allow_alphanumeric:f.elements.allow_alphanumeric.checked})});msg('验证码规则已保存')};$('#ruleTest').onclick=async()=>{const d=await api('/api/admin/code-rules/test',{method:'POST',body:JSON.stringify({subject:$('#ruleSubject').value,body:$('#ruleBody').value})});$('#ruleResult').textContent='识别结果：'+(d.codes.join('、')||'无')};$('#perfRefresh').onclick=()=>loadPerformance().catch(e=>msg(e.message,true));$('#shareForm').onsubmit=async e=>{e.preventDefault();const f=e.currentTarget,d=await api('/api/admin/share-links',{method:'POST',body:JSON.stringify(Object.fromEntries(new FormData(f)))});$('#shareResult').innerHTML='<input readonly value="'+esc(d.link.url)+'"><button type="button" class="secondary" id="copyNewShare">复制链接</button>';$('#copyNewShare').onclick=()=>navigator.clipboard.writeText(d.link.url);await loadShares();msg('临时链接已创建')};document.addEventListener('click',async e=>{const c=e.target.closest('.share-copy');if(c){await navigator.clipboard.writeText(c.dataset.url);c.textContent='已复制';return}const r=e.target.closest('.share-revoke,.share-delete');if(r){const revoke=r.classList.contains('share-revoke');if(!confirm(revoke?'确定撤销？':'确定永久删除这条分享记录？'))return;await api('/api/admin/share-links/'+encodeURIComponent(r.dataset.token)+(revoke?'/revoke':''),{method:revoke?'POST':'DELETE'});await loadShares();msg(revoke?'分享链接已撤销':'分享记录已删除')}const a=e.target.closest('.account-test,.account-reset');if(a){const reset=a.classList.contains('account-reset');a.disabled=true;try{const d=await api('/api/admin/accounts/'+encodeURIComponent(a.dataset.id)+'/'+(reset?'reset':'test'),{method:'POST'});msg(d.message);const h=document.querySelector('[data-health="'+CSS.escape(a.dataset.id)+'"]');if(h)h.textContent=d.health.status==='paused'?'暂停':d.health.status==='ok'?'正常':'异常'}catch(x){msg(x.message,true)}finally{a.disabled=false}}});loadShares().catch(e=>msg(e.message,true));}
const baseShowAdmin=showAdmin;showAdmin=async()=>{await baseShowAdmin();bindPhase2()};
if(TOKEN)showAdmin().catch(()=>showLogin());else showLogin();`;
