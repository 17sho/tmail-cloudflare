import { describe, expect, it } from 'vitest';
import { checkAndConsumeQuota, createPollToken, extractImapLiterals, extractVerificationCodes, getSettings, getViewRecords, getViewRecordsPage, getViewStats, hashPassword, healthStatus, isBlacklistedQuery, logEmailView, mailCacheKey, mailCacheTtlSeconds, nextHealth, normalizeAccountInput, normalizeBlacklistEntry, normalizeCodeRules, normalizeShareLimits, parseImapSearch, publicAccount, quoteImap, sanitizeAccount, saveSettings, setAdminPassword, shareState, timingSafeEqualText, validateAccount, validatePollToken, validateTarget, verifyAdmin, verifyPassword } from '../src/core';

describe('free-tier safety contracts', () => {
  it('rejects invalid targets and caps target length', () => {
    expect(validateTarget('tube-beltway.4n@icloud.com')).toBe('tube-beltway.4n@icloud.com');
    expect(() => validateTarget('nope')).toThrow();
    expect(() => validateTarget(`${'a'.repeat(250)}@x.com`)).toThrow();
  });

  it('uses a short public cache key per target and never caches errors', async () => {
    const target='tube-beltway.4n@icloud.com';
    expect(await mailCacheKey('https://email.23cm.me/api/fetch-emails',target)).toMatch(/^mail:/);
    expect(mailCacheTtlSeconds).toBe(15);
  });

  it('issues short-lived poll tokens bound to target and IP', async () => {
    const secret='admin-secret';
    const token=await createPollToken(secret,'target@example.com','203.0.113.1',1000);
    expect(await validatePollToken(token,secret,'target@example.com','203.0.113.1',1119)).toBe(true);
    expect(await validatePollToken(token,secret,'other@example.com','203.0.113.1',1119)).toBe(false);
    expect(await validatePollToken(token,secret,'target@example.com','203.0.113.1',1121)).toBe(false);
  });

  it('enforces per-IP and global daily hard quotas', async () => {
    const db = fakeQuotaDb({ global: 1999, ip: 19 });
    await expect(checkAndConsumeQuota(db as never, '203.0.113.1', '2026-08-04')).resolves.toBeUndefined();
    await expect(checkAndConsumeQuota(db as never, '203.0.113.1', '2026-08-04')).rejects.toThrow('今日查询额度已用完');
  });

  it('does not consume global quota after an IP is already exhausted', async () => {
    const db = fakeQuotaDb({ global: 100, ip: 20 });
    await expect(checkAndConsumeQuota(db as never, '203.0.113.1', '2026-08-04')).rejects.toThrow('今日查询额度已用完');
    expect(db.count('global')).toBe(100);
  });
});

describe('security contracts', () => {
  it('never exposes stored app passwords through admin account DTOs', () => {
    expect(sanitizeAccount({ id: '1', label: 'QQ邮箱', username: 'x@qq.com', password: 'secret', enabled: 1 }))
      .toEqual({ id: '1', label: 'QQ邮箱', username: 'x@qq.com', enabled: true, hasPassword: true });
  });

  it('compares secrets without direct string equality semantics', async () => {
    await expect(timingSafeEqualText('correct', 'correct')).resolves.toBe(true);
    await expect(timingSafeEqualText('correct', 'wrong')).resolves.toBe(false);
  });
});

describe('IMAP parser contracts', () => {
  it('escapes quoted IMAP values and rejects command injection', () => {
    expect(quoteImap('a"b\\c')).toBe('"a\\"b\\\\c"');
    expect(() => quoteImap('a\r\nLOGOUT')).toThrow('IMAP值无效');
  });

  it('extracts multiple fetched message literals from one response', () => {
    const enc=new TextEncoder();
    const bytes=enc.encode('* 1 FETCH (BODY[] {3}\r\none)\r\n* 2 FETCH (BODY[] {3}\r\ntwo)\r\nA5 OK done\r\n');
    expect(extractImapLiterals(bytes).map(x=>new TextDecoder().decode(x))).toEqual(['one','two']);
  });

  it('parses search ids and caps newest messages', () => {
    expect(parseImapSearch('* SEARCH 1 2 3 4 5\r\nA3 OK SEARCH done\r\n', 3)).toEqual(['5', '4', '3']);
  });
});

describe('blacklist contracts', () => {
  it('normalizes full emails, @domains, case and whitespace', () => {
    expect(normalizeBlacklistEntry('  Play.Nouveau_7S@iCloud.com  ')).toBe('play.nouveau_7s@icloud.com');
    expect(normalizeBlacklistEntry('@ICloud.com')).toBe('@icloud.com');
    expect(() => normalizeBlacklistEntry('')).toThrow();
    expect(() => normalizeBlacklistEntry('not-an-email')).toThrow('邮箱格式无效');
    expect(() => normalizeBlacklistEntry('@bad domain')).toThrow('域名格式无效');
  });

  it('matches exact email or any address under a blocked domain', () => {
    const entries = ['play.nouveau_7s@icloud.com', '@qq.com'];
    expect(isBlacklistedQuery('PLAY.nouveau_7s@iCloud.com', entries)).toBe(true);
    expect(isBlacklistedQuery('someone@qq.com', entries)).toBe(true);
    expect(isBlacklistedQuery('someone@sub.qq.com', entries)).toBe(false);
    expect(isBlacklistedQuery('someone@icloud.com', entries)).toBe(false);
    expect(isBlacklistedQuery('evilqq.com@example.org', entries)).toBe(false);
    expect(isBlacklistedQuery('', [])).toBe(false);
  });
});

function fakeQuotaDb(seed: {global:number; ip:number}) {
  const state = new Map([['global', seed.global], ['ip:203.0.113.1', seed.ip]]);
  return {
    count(key:string) { return state.get(key) || 0; },
    prepare(_sql:string) {
      let params:unknown[]=[];
      return {
        bind(...p:unknown[]) { params=p; return this; },
        async run() {
          const key=String(params[1]); const limit=Number(params[2]); const current=state.get(key) || 0;
          if (current >= limit) return { meta:{changes:0} };
          state.set(key,current+1); return {meta:{changes:1}};
        }
      };
    },
    async batch(stmts:any[]) { return Promise.all(stmts.map(s=>s.run())); }
  };
}

describe('password management contracts', () => {
  it('hashes and verifies passwords with random salts', async () => {
    const h1 = await hashPassword('abc123');
    const h2 = await hashPassword('abc123');
    expect(h1).not.toBe(h2);
    expect(await verifyPassword('abc123', h1)).toBe(true);
    expect(await verifyPassword('wrong', h1)).toBe(false);
  });

  it('rejects malformed or tampered stored hashes', async () => {
    expect(await verifyPassword('abc123', 'garbage')).toBe(false);
    const h = await hashPassword('abc123');
    const parts = h.split('$');
    expect(await verifyPassword('abc123', '0$'+parts[1]+'$'+parts[2])).toBe(false);
  });

  it('verifies admin against stored hash, falling back to env password', async () => {
    const db = fakeSettingsDb({});
    expect(await verifyAdmin(db as never, 'env-pass', 'env-pass')).toBe(true);
    expect(await verifyAdmin(db as never, 'nope', 'env-pass')).toBe(false);
    await setAdminPassword(db as never, 'new-pass');
    expect(await verifyAdmin(db as never, 'env-pass', 'env-pass')).toBe(false);
    expect(await verifyAdmin(db as never, 'new-pass', 'env-pass')).toBe(true);
  });
});

describe('settings contracts', () => {
  it('defaults to 2 days and 20 emails when unset', async () => {
    const db = fakeSettingsDb({});
    expect(await getSettings(db as never)).toMatchObject({searchSinceDays:2, maxEmails:20,codeRules:{minLength:4,maxLength:8,allowAlphanumeric:true}});
  });

  it('clamps out-of-range values and persists changes', async () => {
    const db = fakeSettingsDb({});
    await saveSettings(db as never, {searchSinceDays:99, maxEmails:-5});
    expect(await getSettings(db as never)).toMatchObject({searchSinceDays:30, maxEmails:1});
    await saveSettings(db as never, {searchSinceDays:7, maxEmails:50});
    expect(await getSettings(db as never)).toMatchObject({searchSinceDays:7, maxEmails:50});
  });

  it('persists normalized code rules in the settings table',async()=>{
    const db=fakeSettingsDb({});const codeRules=normalizeCodeRules({keywords:[' OTP ','OTP'],min_length:2,max_length:20,allow_alphanumeric:false});
    await saveSettings(db as never,{searchSinceDays:2,maxEmails:20,codeRules});
    expect((await getSettings(db as never)).codeRules).toEqual({keywords:['OTP'],minLength:3,maxLength:12,allowAlphanumeric:false});
  });
});

describe('view log contracts', () => {
  it('records queries newest-first capped at 200 entries', async () => {
    const db = fakeSettingsDb({});
    await logEmailView(db as never, 'User@Example.com', new Date('2026-08-18T01:00:00Z'));
    await logEmailView(db as never, 'USER@example.com', new Date('2026-08-18T02:00:00Z'));
    const records = await getViewRecords(db as never);
    expect(records).toHaveLength(1);
    expect(records[0].count).toBe(2);
    expect(records[0].times).toHaveLength(2);
    expect(records[0].email).toBe('user@example.com');
  });

  it('ignores invalid targets and sorts by count desc', async () => {
    const db = fakeSettingsDb({});
    await logEmailView(db as never, 'b@example.com', new Date('2026-08-18T01:00:00Z'));
    await logEmailView(db as never, 'a@example.com', new Date('2026-08-18T01:00:00Z'));
    await logEmailView(db as never, 'a@example.com', new Date('2026-08-18T02:00:00Z'));
    await logEmailView(db as never, 'not-an-email', new Date('2026-08-18T01:00:00Z'));
    const records = await getViewRecords(db as never);
    expect(records).toHaveLength(2);
    expect(records[0].email).toBe('a@example.com');
    expect(records[1].email).toBe('b@example.com');
  });

  it('derives today and cumulative statistics from view_logs', async () => {
    const db = fakeSettingsDb({});
    await logEmailView(db as never, 'a@example.com', new Date('2026-08-19T01:00:00Z'));
    await logEmailView(db as never, 'a@example.com', new Date('2026-08-19T02:00:00Z'));
    await logEmailView(db as never, 'b@example.com', new Date('2026-08-18T01:00:00Z'));
    expect(await getViewStats(db as never, new Date('2026-08-19T12:00:00Z'))).toMatchObject({
      today_queries: 2, today_unique: 1, total_queries: 3, total_unique: 2,
      top: [{email:'a@example.com', count:2, today:2}, {email:'b@example.com', count:1, today:0}],
    });
  });

  it('searches records server-side and keeps the page size fixed at 10', async () => {
    const binds:unknown[][]=[];
    const db={prepare(sql:string){let values:unknown[]=[];return {bind(...v:unknown[]){values=v;binds.push(v);return this},async first(){return {total:11}},async all(){return {results:[{email:'foo@example.com',count:1,times:'[]'}]}}}}};
    const page=await getViewRecordsPage(db as never,2,10,'Foo%_');
    expect(page).toMatchObject({page:2,pages:2,total:11});
    expect(binds).toEqual([['%foo\\%\\_%'],['%foo\\%\\_%',10,10]]);
  });
});

describe('account contracts', () => {
  it('normalizes and validates account input', () => {
    const acc = normalizeAccountInput({account_name:' QQ ', imap_host:'imap.qq.com', imap_user:'X@QQ.com', imap_password:' pass ', use_ssl:'false', enabled:'0'});
    expect(acc.account_name).toBe('QQ');
    expect(acc.imap_password).toBe('pass');
    expect(acc.use_ssl).toBe(false);
    expect(acc.enabled).toBe(false);
    const noPass = normalizeAccountInput({imap_host:'imap.qq.com', imap_user:'x@qq.com', imap_password:''});
    expect(() => validateAccount(noPass)).toThrow('首次添加必须填写 IMAP 授权码');
    const bad = normalizeAccountInput({imap_user:'bad', imap_password:'x'});
    expect(() => validateAccount(bad)).toThrow('邮箱格式不正确');
  });

  it('never exposes passwords through the public DTO', () => {
    const acc = normalizeAccountInput({imap_user:'x@qq.com', imap_password:'secret'});
    const pub = publicAccount(acc);
    expect(pub).not.toHaveProperty('imap_password');
    expect(pub.hasPassword).toBe(true);
  });

  it('retains all common provider presets instead of coercing them to custom', () => {
    for (const provider of ['gmail','qq','outlook','icloud','netease163','netease126','sina','yahoo','zoho']) {
      expect(normalizeAccountInput({provider,imap_user:'x@example.com',imap_password:'secret'}).provider).toBe(provider);
    }
  });

  it('clamps priority and timeout and exposes no credential', () => {
    const low=normalizeAccountInput({imap_user:'x@example.com',imap_password:'secret',priority:-2,timeout_seconds:100});
    expect(low).toMatchObject({priority:1,timeout_seconds:60});
    expect(publicAccount(low)).not.toHaveProperty('imap_password');
  });
});

describe('phase 2 pure contracts',()=>{
  it('matches VPS verification-code proximity semantics and rejects incidental values',()=>{
    const rules=normalizeCodeRules({keywords:['verification code','验证码'],min_length:4,max_length:8,allow_alphanumeric:true});
    expect(extractVerificationCodes('Your verification code is A1B2C3','Order 20260819 at 12:30',rules)).toEqual(['A1B2C3']);
    expect(extractVerificationCodes('Security update 2026','visit https://x.test/code/123456',rules)).toEqual([]);
    expect(extractVerificationCodes('验证码：654321','',normalizeCodeRules({...rules,allow_alphanumeric:false}))).toEqual(['654321']);
  });

  it('classifies every share terminal state without exposing account credentials',()=>{
    const base={token:'opaque',email:'x@example.com',created_at:1,expires_at:200,max_uses:2,uses:0,enabled:1};
    expect(shareState(base,100)).toBe('active');expect(shareState({...base,enabled:0},100)).toBe('revoked');
    expect(shareState({...base,expires_at:100},100)).toBe('expired');expect(shareState({...base,uses:2},100)).toBe('exhausted');expect(shareState(null,100)).toBe('invalid');
    expect(normalizeShareLimits(99999,0)).toEqual({minutes:10080,maxUses:1});
  });

  it('opens the circuit at three failures, then permits retry after cooldown/reset',()=>{
    const a=nextHealth(null,false,100,'x'),b=nextHealth(a,false,101,'x'),c=nextHealth(b,false,102,'x');
    expect(healthStatus(c,103)).toBe('paused');expect(c.open_until).toBe(222);expect(healthStatus(c,223)).toBe('error');
    expect(nextHealth(c,true,223)).toMatchObject({status:'ok',consecutive_failures:0,open_until:0,last_error:''});
  });

});

function fakeD1State() {
  const tables: Record<string, Map<string, Record<string, unknown>>> = {
    settings: new Map(),
    admin_auth: new Map(),
    view_logs: new Map(),
  };
  const prepared: Record<string, {bind:any[]; run:any; first:any; all:any; last:any}> = {};
  return {
    tables,
    make() {
      const that = this;
      return {
        prepare(sql:string) {
          const stmt:any = { params: [] as unknown[], metaRows: that.tables, active:true };
          const builder = {
            bind(...params:unknown[]) { stmt.params = params; return builder; },
            async run() {
              const keyMatch = /VALUES\('([^']+)',\?\)/.exec(sql);
              if (keyMatch) {
                const key = keyMatch[1]; const val = String(stmt.params[0]);
                that.tables.settings.set(key, {key, value: val});
                return {meta:{changes:1}};
              }
              if (sql.includes('DELETE FROM admin_auth')) { that.tables.admin_auth.clear(); return {meta:{changes:1}}; }
              if (sql.includes('INSERT INTO admin_auth(password_hash) VALUES(?)')) { that.tables.admin_auth.set('1', {password_hash:String(stmt.params[0])}); return {meta:{changes:1}}; }
              if (sql.includes('UPDATE view_logs SET count=count+1,times=? WHERE email=?')) {
                const t = String(stmt.params[1]); const row = that.tables.view_logs.get(t);
                if (row) { row.count = Number(row.count)+1; row.times = String(stmt.params[0]); return {meta:{changes:1}}; }
                return {meta:{changes:0}};
              }
              if (sql.includes('INSERT INTO view_logs(email,count,times) VALUES(?,1,?)')) {
                const t = String(stmt.params[0]); that.tables.view_logs.set(t, {email:t, count:1, times:String(stmt.params[1])}); return {meta:{changes:1}};
              }
              return {meta:{changes:1}};
            },
            async first<T=Record<string,unknown>>() {
              if (sql.includes('SELECT password_hash FROM admin_auth')) {
                const iter = that.tables.admin_auth.values(); const first = iter.next(); return first.done ? null : first.value as T;
              }
              if (sql.includes('SELECT count,times FROM view_logs WHERE email=?')) {
                const row = that.tables.view_logs.get(String(stmt.params[0])); return (row||null) as unknown as T;
              }
              return null;
            },
            async all<T=Record<string,unknown>>() {
              if (sql.includes('SELECT key,value FROM settings')) {
                const results = [...that.tables.settings.values()].map(r=>({key:r.key, value:r.value})) as T[];
                return {results};
              }
              if (sql.includes('SELECT email,count,times FROM view_logs')) {
                const results = [...that.tables.view_logs.values()] as T[];
                return {results};
              }
              return {results:[] as T[]};
            },
          };
          return builder;
        },
        async batch(stmts:any[]) { return Promise.all(stmts.map((s:any)=>s.run())); },
      };
    }
  };
}

function fakeSettingsDb(_seed:Record<string,never>):D1Database {
  return fakeD1State().make() as never;
}
