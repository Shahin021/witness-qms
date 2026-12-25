import {test} from 'node:test'
import assert from 'node:assert/strict'
import {EventEmitter} from 'node:events'
import {walletSession,compare} from './wallet.mjs'

const account='0x'+'ab'.repeat(20),other='0x'+'dd'.repeat(20)

function fixture(){
 let state,msg,busy
 const session=walletSession((s,m,b=false)=>{state=s;msg=m;busy=b})
 const p=new EventEmitter(),calls=[]
 p.request=async({method})=>{calls.push(method);return method==='eth_chainId'?'0x4c18':[account]}
 return {session,p,calls,get state(){return state},get msg(){return msg},get busy(){return busy}}
}

test('read-only methods and account / chain events',async()=>{
 const f=fixture();assert.deepEqual(f.calls,[])
 await f.session.connect(f.p,'Wallet')
 assert.deepEqual(f.calls,['eth_requestAccounts','eth_chainId'])
 assert.equal(f.state.chain,'19480')
 assert.match(compare(f.state,{sender:account,to:other}),/matches the transaction sender/)
 f.p.emit('accountsChanged',[other]);assert.equal(f.state.account,other)
 assert.match(compare(f.state,{sender:account,to:other}),/outer transaction destination/)
 f.p.emit('chainChanged','0x1');assert.match(compare(f.state,{sender:other,to:account}),/Wrong network/)
 f.p.emit('chainChanged','0x4c18');assert.match(compare(f.state,null),/Verify/)
 f.p.emit('accountsChanged',[]);assert.equal(f.state,null)
 assert.equal(f.p.listenerCount('disconnect'),0)
})

test('manual address and detach',async()=>{
 const f=fixture();assert.equal(f.session.watch('0x1234'),false)
 assert.equal(f.session.watch(null),false)
 assert(f.session.watch(account));assert(f.state.manual);assert.deepEqual(f.calls,[])
 f.session.stop();assert.equal(f.state,null)
})

test('reject, pending, unauthorized, disconnect and invalid network',async()=>{
 const f=fixture()
 await f.session.connect(f.p);f.p.emit('disconnect');assert.equal(f.state,null)
 await f.session.connect(f.p);f.p.emit('chainChanged','a');assert.equal(f.state,null)
 f.p.request=()=>Promise.reject({code:4001});await f.session.connect(f.p);assert.match(f.msg,/cancelled/)
 f.p.request=()=>Promise.reject({code:-32002});await f.session.connect(f.p);assert.match(f.msg,/pending request/)
 f.p.request=()=>Promise.reject({code:4100});await f.session.connect(f.p);assert.match(f.msg,/not authorized/)
 f.p.request=async()=>[];await f.session.connect(f.p);assert.match(f.msg,/locked|No account/)
})

test('late permission after cancel cannot replace a watched address',async()=>{
 const f=fixture();let done
 f.p.request=()=>new Promise(r=>done=r)
 const pending=f.session.connect(f.p);f.session.stop();f.session.watch(other);done([account]);await pending
 assert.equal(f.state.account,other)
})

test('competing provider switch cancels first provider late response and cleans listeners',async()=>{
 const f=fixture()
 const p1=new EventEmitter(),p2=new EventEmitter()
 let done1
 p1.request=()=>new Promise(r=>done1=r)
 p2.request=async({method})=>method==='eth_chainId'?'0x4c18':[other]
 const first=f.session.connect(p1,'First\u0000Wallet')
 assert.equal(f.busy,true)
 await f.session.connect(p2,'Second Wallet')
 done1([account]);await first
 assert.equal(f.state.account,other)
 assert.equal(f.state.name,'Second Wallet')
 assert.equal(p1.listenerCount('disconnect'),0)
 f.session.stop()
 assert.equal(p2.listenerCount('disconnect'),0)
})

test('contract creation and metadata sanitization in compare()',()=>{
 const f=fixture()
 f.session.watch(account)
 assert.match(compare(f.state,{sender:account,to:null,isContractCreation:true}),/Contract creation: no outer destination/)
 assert.match(compare(f.state,{sender:other,to:null,isContractCreation:true}),/No match.*Contract creation/)
 assert.match(compare(f.state,{sender:account,to:account}),/both sender and outer destination/)
 assert.match(compare(f.state,{}),/Sender unavailable/)
})
