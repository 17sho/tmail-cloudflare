import { connect } from 'cloudflare:sockets';
import PostalMime from 'postal-mime';
import { extractImapLiterals, parseImapSearch, quoteImap, type AccountRecord } from './core';

const enc=new TextEncoder();

class ImapSession {
  private socket:ReturnType<typeof connect>;
  private reader:ReadableStreamDefaultReader<any>;
  private writer:WritableStreamDefaultWriter<any>;
  private buffer=new Uint8Array();
  private tag=0;
  constructor(host:string,port:number,secure:boolean){
    this.socket=connect({hostname:host,port},{secureTransport:secure?'on':'off',allowHalfOpen:true});
    this.reader=this.socket.readable.getReader(); this.writer=this.socket.writable.getWriter();
  }
  async open(){ await this.socket.opened; await this.readUntilLine(x=>x.startsWith('* OK')); }
  private append(a:Uint8Array,b:Uint8Array){const x=new Uint8Array(a.length+b.length);x.set(a);x.set(b,a.length);return x}
  private async fill(){const {value,done}=await this.reader.read();if(done||!value)throw new Error('IMAP连接已关闭');this.buffer=this.append(this.buffer,value);if(this.buffer.length>3_000_000)throw new Error('邮件响应过大')}
  private takeLine():string|null {const i=this.buffer.findIndex((v,n)=>v===10&&n>0&&this.buffer[n-1]===13);if(i<0)return null;const s=new TextDecoder().decode(this.buffer.slice(0,i-1));this.buffer=this.buffer.slice(i+1);return s}
  private async readUntilLine(ok:(line:string)=>boolean){for(;;){const line=this.takeLine();if(line!==null){if(ok(line))return line;continue}await this.fill()}}
  async command(command:string):Promise<Uint8Array>{
    const tag=`A${++this.tag}`; await this.writer.write(enc.encode(`${tag} ${command}\r\n`));
    const chunks:Uint8Array[]=[]; let total=0;
    for(;;){
      let line=this.takeLine(); if(line===null){await this.fill();continue}
      const lineBytes=enc.encode(line+'\r\n'); chunks.push(lineBytes); total+=lineBytes.length;
      const literal=/\{(\d+)\}$/.exec(line); if(literal){const n=Number(literal[1]);while(this.buffer.length<n)await this.fill();chunks.push(this.buffer.slice(0,n));total+=n;this.buffer=this.buffer.slice(n)}
      if(line.startsWith(`${tag} `)){
        if(!line.startsWith(`${tag} OK`))throw new Error('IMAP命令失败');
        const out=new Uint8Array(total);let pos=0;for(const c of chunks){out.set(c,pos);pos+=c.length}return out;
      }
    }
  }
  async close(){try{await this.command('LOGOUT')}catch{}try{await this.socket.close()}catch{}}
}

function formatDate(d?:string|Date){if(!d)return '';const date=new Date(d);return Number.isNaN(date.valueOf())?'':new Intl.DateTimeFormat('zh-CN',{timeZone:'Asia/Shanghai',year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit',hour12:false}).format(date).replaceAll('/','-')+' 北京时间'}
function bodyText(mail:any){return String(mail.text||mail.html||'').replace(/<style[\s\S]*?<\/style>|<script[\s\S]*?<\/script>|<[^>]+>/gi,' ').replace(/&nbsp;/g,' ').replace(/&amp;/g,'&').replace(/\s+\n/g,'\n').trim().slice(0,100000)}

export async function fetchMailbox(account:AccountRecord,target:string,max=20,days=2):Promise<{emails:any[];warning?:string}> {
  const imap=new ImapSession(account.imap_host,account.imap_port,account.use_ssl);
  try{
    await imap.open(); await imap.command(`LOGIN ${quoteImap(account.imap_user)} ${quoteImap(account.imap_password)}`); await imap.command(`EXAMINE ${quoteImap(account.mailbox)}`);
    const since=new Date(Date.now()-days*86400000).toLocaleDateString('en-GB',{day:'2-digit',month:'short',year:'numeric'}).replace(/ /g,'-');
    const search=new TextDecoder().decode(await imap.command(`UID SEARCH SINCE ${since} TO ${quoteImap(target)}`));
    const ids=parseImapSearch(search,max); const emails=[];
    if(ids.length){
      const fetched=await imap.command(`UID FETCH ${ids.join(',')} (BODY.PEEK[])`);
      const raws=extractImapLiterals(fetched);
      if(raws.length!==ids.length)throw new Error('邮件格式异常');
      for(let i=0;i<raws.length;i++){
        const mail=await PostalMime.parse(raws[i]); const body=bodyText(mail);
        emails.push({id:ids[i],subject:mail.subject||'(无主题)',from:mail.from?.address?`${mail.from.name||''} <${mail.from.address}>`.trim():mail.from?.name||'',date:formatDate(mail.date),preview:body.replace(/\s+/g,' ').slice(0,180),body});
      }
    }
    return {emails};
  } finally {await imap.close()}
}

export async function testMailboxConnection(account:AccountRecord):Promise<void> {
  const imap=new ImapSession(account.imap_host,account.imap_port,account.use_ssl);
  try {await imap.open();await imap.command(`LOGIN ${quoteImap(account.imap_user)} ${quoteImap(account.imap_password)}`);await imap.command(`EXAMINE ${quoteImap(account.mailbox)}`);}
  finally {await imap.close()}
}
