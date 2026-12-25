import {mountWallet} from './wallet.mjs'
import {decodeSignedTransaction} from '../src/evm/transaction.js'
import {verifyTransactionFinalityStrict} from '../src/tx-evidence.js'
import {sanitizeTransactionEvidencePackage} from '../src/http-utils.js'
import direct from '../vectors/tx-evidence/qms_testnet2_genuine_tx_186_direct.json'
import ancestry from '../vectors/tx-evidence/qms_testnet2_genuine_tx_186_ancestry.json'

const $=id=>document.getElementById(id),tau=Math.PI*2
const MAX_PROOF_BYTES=10485760
const HASH_RE=/^0x[0-9a-f]{64}$/i

function draw(ctx,hash,color){
 const c=ctx;c.setTransform(2.5,0,0,2.5,630,630);c.clearRect(-300,-252,600,504)
 const safeHash=typeof hash==='string'&&/^0x[0-9a-f]{4}/i.test(hash)?hash:direct.tx_hash
 const angle=parseInt(safeHash.slice(2,6),16)/65536*tau||0
 c.lineWidth=.6;c.strokeStyle='#93988c';c.beginPath();c.arc(0,0,228,0,tau);c.stroke()
 for(let i=0;i<180;i++){let a=tau*i/180;c.beginPath();for(let r of [232,i%15?235:242])c.lineTo(r*Math.cos(a),r*Math.sin(a));c.stroke()}
 for(let i=0;i<210;i++){
  let a=tau*i/210, twist=3*a+angle, ca=Math.cos(a),sa=Math.sin(a)
  c.strokeStyle=Math.sin(2*a+angle)>.12?color:'#172a27';c.lineWidth=.88
  c.beginPath()
  for(let j=0;j<=120;j++){
   let b=tau*j/120,u=70*Math.cos(b),v=33*Math.sin(b),r=144+u*Math.cos(twist)-v*Math.sin(twist)+8*Math.sin(5*a+angle),t=(u*Math.sin(twist)+v*Math.cos(twist))*1.28
   c.lineTo(r*ca-t*sa,r*sa+t*ca)}
  c.stroke()}
 c.strokeStyle=color==='#f44e20'?'#e65b35':color;c.beginPath();c.arc(0,0,58,0,tau);c.stroke()
}

const updateWallet=mountWallet()
// Explicit single-source-of-truth state (prevents stale proof resurrection & silent tamper restoration)
let activePkg=null,activeSource=null,activeTampered=false,activeVerified=false,opId=0,activeFade=null

const rotor=document.querySelector('.rotor'), reduce=matchMedia('(prefers-reduced-motion: reduce)')
const states={
 READY:['#f44e20','#b34316',1,'◌'],
 CHECKING:['#155dff','#144cc6',3,'…'],
 VERIFIED:['#0ca56d','#096844',1,'✓'],
 INVALID:['#e32738','#b52130',0,'×'],
 INCOMPLETE:['#92999d','#555e65',.22,'?']
}
let frame,rate=1

function pruneRotor(keep){
 while(rotor.children.length>1){
  const first=rotor.firstElementChild
  if(first===keep)break
  first.remove()
 }
}

function seal(state,hash=direct.tx_hash){
 const [ink,tone,speed,symbol]=states[state]
 $('state').textContent=state
 $('tick').textContent=symbol
 for(const el of [document.querySelector('.art'),$('panel')])el.style.setProperty('--tone',tone)
 if(activeFade){try{activeFade.cancel()}catch{};activeFade=null}
 const current=rotor.lastElementChild||document.createElement('canvas')
 const next=current.cloneNode(false)
 if(!next.width){next.width=1260;next.height=1260;next.setAttribute('aria-hidden','true')}
 draw(next.getContext('2d'),hash,ink)
 const ms=reduce.matches||state==='READY'?0:state==='CHECKING'?260:680
 if(ms){
  pruneRotor(current)
  rotor.append(next)
  const fade=next.animate([{opacity:0},{opacity:1}],{duration:ms,easing:'ease-in-out'})
  activeFade=fade
  const done=()=>{if(activeFade===fade)activeFade=null;pruneRotor(next)}
  fade.onfinish=done
  fade.oncancel=done
 }else{
  rotor.replaceChildren(next)
 }
 cancelAnimationFrame(frame)
 const spin=rotor.getAnimations().find(a=>a!==activeFade)
 if(!spin)return
 const start=performance.now(),from=rate
 function ease(now){
  const t=ms?Math.min(1,Math.max(0,(now-start)/ms)):1
  rate=from+(speed-from)*t*t*(3-2*t)
  spin.updatePlaybackRate(rate)
  if(t<1)frame=requestAnimationFrame(ease)
 }
 ease(start)
}

function setHeightLabel(text,ok=false){
 const h=$('height')
 const s=String(text)
 h.textContent=s
 if(ok&&s.length>4){
  const size=Math.max(2.6,Math.min(6,24/s.length))
  h.style.fontSize=size+'cqw'
 }else{
  h.style.fontSize=''
 }
}

function removeFileOption(){
 const fileOpt=$('mode').querySelector('[value=file]')
 if(fileOpt)fileOpt.remove()
}

function clearView(preserveActive=false){
 updateWallet(null)
 activeVerified=false
 for(let k of ['steps','detail','hash','err','meta','finger'])$(k).replaceChildren()
 setHeightLabel('—',false)
 $('title').textContent='Checking proof…'
 $('save').disabled=true
 $('tamper').disabled=true
 $('tamper').textContent='Alter one byte'
 if(!preserveActive){
  activePkg=null
  activeSource=null
  activeTampered=false
  removeFileOption()
 }
}

function resetExpectedNote(){
 const note=$('expectedHashNote')
 note.className=''
 note.textContent='Optional: paste the full transaction hash from your own record. Without it, Witness checks the hash supplied inside the proof file.'
}

function renderReadyVisuals(){
 seal('READY')
 setHeightLabel('186',false)
 $('finger').textContent='SAMPLE / 186'
 $('title').textContent='Ready to verify'
 $('meta').textContent='Import a proof or try the historical sample.'
}

function ready(){
 ++opId
 clearView(false)
 $('mode').value=''
 $('file').value=''
 $('expectedHash').value=''
 resetExpectedNote()
 renderReadyVisuals()
}

function fail(kind='malformed',hash,detailMsg){
 ++opId
 clearView(false)
 $('mode').value=''
 $('file').value=''
 const isMissing=kind==='incomplete'
 const isUnsupported=kind==='unsupported'
 seal(isMissing?'INCOMPLETE':'INVALID',hash)
 if(isMissing){
  $('title').textContent='Incomplete evidence'
  $('meta').textContent=detailMsg||'A required part of the proof is missing.'
 }else if(isUnsupported){
  $('title').textContent='Unsupported protocol'
  $('meta').textContent=detailMsg||'This proof uses a protocol not supported by Witness on QMS Testnet 2.'
 }else if(kind==='oversize'){
  $('title').textContent='File too large'
  $('meta').textContent=detailMsg||'Proof file exceeds the 10 MiB safety limit.'
 }else if(kind==='cancelled'){
  $('title').textContent='Import cancelled'
  $('meta').textContent='File selection was cancelled. Previous state was cleared.'
 }else{
  $('title').textContent='Import rejected'
  $('meta').textContent=detailMsg||'Choose a valid Witness transaction JSON file up to 10 MiB.'
 }
 $('detail').textContent='Previous verified results were cleared and export is disabled.'
}

function isNonEmptyProofArray(arr){
 return Array.isArray(arr)&&arr.length>0&&arr.every(x=>typeof x==='string'&&x.length>2)
}

function isValidTxIndex(v){
 if(v===null||v===undefined||v==='')return false
 if(typeof v==='number')return Number.isInteger(v)&&v>=0
 if(typeof v==='string')return /^(?:0x[0-9a-fA-F]+|[0-9]+)$/.test(v)
 return false
}

function incomplete(p){
 const fin=p.finality_bundle??p.checkpoint?.finality_bundle
 if([p.tx_hash,p.transaction?.raw,p.receipt?.raw,p.evm_header,fin].some(v=>v==null||v===''))return true
 if(!isValidTxIndex(p.tx_index))return true
 if(!isNonEmptyProofArray(p.transaction?.proof)||!isNonEmptyProofArray(p.receipt?.proof))return true
 if(typeof p.evm_header!=='object'||Array.isArray(p.evm_header))return true
 if([p.evm_header.number,p.evm_header.transactionsRoot,p.evm_header.receiptsRoot,p.evm_header.stateRoot].some(v=>typeof v!=='string'||!v))return true
 return false
}

function getValidatedExpectedHash(){
 const raw=$('expectedHash').value.trim()
 if(!raw)return {provided:false,valid:true,value:null}
 if(!HASH_RE.test(raw))return {provided:true,valid:false,value:raw}
 return {provided:true,valid:true,value:raw.toLowerCase()}
}

function renderHashLine(kind,hashText){
 const el=$('hash')
 el.replaceChildren()
 const badge=document.createElement('span')
 if(kind==='matched'){
  badge.className='hashBadge matched'
  badge.textContent='Externally matched hash'
 }else if(kind==='mismatch'){
  badge.className='hashBadge warn'
  badge.textContent='Hash mismatch'
 }else if(kind==='file'){
  badge.className='hashBadge'
  badge.textContent='File-supplied hash'
 }else{
  badge.className='hashBadge warn'
  badge.textContent='Unverified claimed hash'
 }
 el.append(badge,document.createTextNode(' '+hashText))
}

async function isStrictOnlyHashMismatch(result,proofPkg,alter,expectedHashProvided){
 if(result.valid===true||alter||!expectedHashProvided)return false
 const errors=Array.isArray(result.errors)?result.errors:[]
 if(errors.length!==1||errors[0]!=='expected_transaction_hash_mismatch')return false
 const c=result.checks||{}
 const fc=result.finality_result?.checks||{}
 if(
  result.finality_result?.valid!==true||
  fc.key_authorized!==true||
  fc.hybrid_signature!==true||
  c.input_limits!==true||
  c.schema!==true||
  c.finality_proof!==true||
  c.checkpoint===false||
  c.finality_consistency===false||
  c.ancestry!==true||
  c.evm_header!==true||
  c.transaction_encoding!==true||
  c.transaction_hash_match!==true||
  c.transaction_inclusion!==true||
  c.receipt_encoding!==true||
  c.receipt_inclusion!==true||
  c.envelope_type_match!==true||
  c.expected_tx_hash!==false||
  c.expected_block_number===false||
  c.min_finalized_height===false
 ){
  return false
 }
 // Independently verify complete evidence against its own transaction hash
 const selfCheck=await verifyTransactionFinalityStrict(proofPkg,proofPkg.tx_hash)
 return selfCheck.valid===true
}

async function run(pkg,alter=false,source=null){
 const seq=++opId
 clearView(true)
 try{
  if(!pkg||typeof pkg!=='object'||Array.isArray(pkg))return fail('malformed')
  if(pkg.protocol!==undefined&&pkg.protocol!=='qms-cft-hybrid'){
   return fail('unsupported',undefined,'Protocol "'+String(pkg.protocol).slice(0,48)+'" is not supported. Only qms-cft-hybrid is verified on QMS Testnet 2.')
  }
  if(incomplete(pkg))return fail('incomplete')
  if(!HASH_RE.test(pkg.tx_hash)||typeof pkg.transaction.raw!=='string')return fail('malformed')
  if(pkg.ancestry_headers!==undefined&&!Array.isArray(pkg.ancestry_headers))return fail('malformed')

  // Bind active proof immediately so recovering from a bad expected hash verifies ONLY this proof
  const nextSource=source??($('mode').value||'direct')
  activePkg=structuredClone(pkg)
  activeSource=nextSource
  activeTampered=Boolean(alter)
  activeVerified=false

  const exp=getValidatedExpectedHash()
  if(!exp.valid){
   seal('INVALID',activePkg.tx_hash)
   $('title').textContent='Invalid expected hash'
   $('meta').textContent='Expected transaction hash must be 0x followed by 64 hex characters.'
   $('expectedHashNote').className='bad'
   $('expectedHashNote').textContent='Enter 0x followed by 64 hexadecimal characters, or leave blank.'
   $('detail').textContent=activeTampered
    ?'Altered proof remains active and invalid. Fix or clear the expected hash, or click Restore proof.'
    :'Fix or clear the expected hash field to verify this proof.'
   $('tamper').disabled=!activeTampered
   $('tamper').textContent=activeTampered?'Restore proof':'Alter one byte'
   return
  }
  resetExpectedNote()

  seal('CHECKING',activePkg.tx_hash)
  const p=structuredClone(activePkg)
  if(activeTampered)p.transaction.raw=p.transaction.raw.slice(0,-2)+(p.transaction.raw.endsWith('00')?'01':'00')

  const targetHash=exp.provided?exp.value:p.tx_hash
  const t0=performance.now()
  const r=await verifyTransactionFinalityStrict(p,targetHash)
  if(seq!==opId)return

  const isOnlyHashMismatch=await isStrictOnlyHashMismatch(r,p,activeTampered,exp.provided)
  if(seq!==opId)return

  const elapsedMs=(performance.now()-t0).toFixed(1)
  const ok=r.valid===true&&!activeTampered
  activeVerified=ok
  const checks=r.checks||{}
  const f=r.finality_result?.checks||{}

  if(ok){
   try{
    const {tx}=decodeSignedTransaction(p.transaction.raw)
    updateWallet({
     sender:tx.getSenderAddress().toString().toLowerCase(),
     to:tx.to?tx.to.toString().toLowerCase():null,
     isContractCreation:!tx.to
    })
   }catch{
    updateWallet({})
   }
  }else{
   updateWallet(null)
  }

  const srcLabel=activeSource==='file'?'Imported file':'Historical sample'
  const metaEl=$('meta')
  metaEl.replaceChildren()
  if(ok){
   $('title').textContent='Transaction finalized'
   metaEl.append(document.createTextNode(`${srcLabel} · ${r.execution_succeeded?'Execution succeeded':'Execution reverted'} · ${elapsedMs} ms local`))
   if(!r.execution_succeeded){
    const rev=document.createElement('span')
    rev.className='reverted'
    rev.textContent='Reverted (still finalized)'
    metaEl.append(rev)
   }
   renderHashLine(exp.provided?'matched':'file',p.tx_hash)
   setHeightLabel(r.verified_block_number,true)
   $('finger').textContent='TX / '+p.tx_hash.slice(-8)
   seal('VERIFIED',p.tx_hash)
  }else if(isOnlyHashMismatch){
   $('title').textContent='Hash mismatch'
   metaEl.textContent=`${srcLabel} · Valid finality for a different transaction · ${elapsedMs} ms local`
   renderHashLine('mismatch',`Expected ${exp.value} ≠ file tx ${p.tx_hash}`)
   setHeightLabel('≠',false)
   $('finger').textContent='MISMATCH'
   seal('INVALID',p.tx_hash)
  }else{
   $('title').textContent=activeTampered?'Altered proof rejected':'Proof rejected'
   metaEl.textContent=`${srcLabel} · Verification failed · ${elapsedMs} ms local`
   renderHashLine('unverified',p.tx_hash)
   setHeightLabel('×',false)
   $('finger').textContent='UNVERIFIED'
   seal('INVALID',p.tx_hash)
  }

  $('save').disabled=!ok
  $('tamper').disabled=!ok&&!activeTampered
  $('tamper').textContent=activeTampered?'Restore proof':'Alter one byte'

  const list=[
   ['Genesis key',f.key_authorized,'The signer matches the public key pinned to QMS Testnet 2 genesis.'],
   ['Hybrid signature',f.hybrid_signature,'Both ML-DSA-44 and Ed25519 signatures authenticate the finalized beacon root.'],
   ['Block binding',checks.finality_proof&&checks.ancestry&&checks.evm_header,'SSZ inclusion and the execution header link the block to the signed root.'],
   ['Transaction',checks.transaction_hash_match&&checks.transaction_inclusion,'The transaction bytes match the expected hash and the block’s transaction trie.'],
   ['Receipt',checks.receipt_inclusion&&checks.envelope_type_match,'The receipt belongs to the same transaction position in the block.']
  ]
  for(const [name,pass,desc] of list){
   const b=document.createElement('button')
   b.className='step'
   const label=document.createElement('span')
   const status=document.createElement('small')
   label.textContent=name
   status.textContent=pass?'✓ Passed':'× Unverified'
   if(!pass)status.className='bad'
   b.append(status,label)
   b.onclick=()=>{
    for(const t of $('steps').children)t.classList.remove('active')
    b.classList.add('active')
    $('detail').textContent=pass?desc:'This check did not establish validity.'
   }
   $('steps').append(b)
  }

  if(ok){
   const modeText=r.finality_mode==='direct'?'Direct finality':'Finalized via block '+r.verified_finalized_block_number
   const hashNote=exp.provided?'Matched your expected hash.':'Hash came from the file (enter an expected hash above to bind your own record).'
   const execNote=r.execution_succeeded?'':' Note: execution reverted on-chain (status 0), though inclusion is finalized.'
   $('detail').textContent=`Verified locally · ${modeText} · ${hashNote}${execNote} Select a check to inspect it.`
  }else if(isOnlyHashMismatch){
   $('detail').textContent='This proof is cryptographically valid for its own transaction, NOT forged finality. However, it does not match the expected hash you entered. No payment is authorized.'
  }else if(activeTampered){
   $('detail').textContent='This altered proof failed verification. Export and wallet comparison remain disabled until you click Restore proof.'
  }else{
   $('detail').textContent='This evidence cannot confirm the transaction. No payment is authorized.'
  }
 }catch{
  if(seq===opId)fail('malformed')
 }
}

function invalidateOnInputChange(){
 ++opId
 updateWallet(null)
 activeVerified=false
 $('save').disabled=true
 for(let k of ['steps','detail','hash','err','meta'])$(k).replaceChildren()
 const exp=getValidatedExpectedHash()
 if(!exp.valid){
  $('expectedHashNote').className='bad'
  $('expectedHashNote').textContent='Enter 0x followed by 64 hexadecimal characters, or leave blank.'
  seal('INVALID',activePkg?.tx_hash||direct.tx_hash)
  $('title').textContent='Invalid expected hash'
  $('meta').textContent='Fix or clear the expected hash field before verifying.'
  setHeightLabel('!',false)
  $('tamper').disabled=!activeTampered
  $('tamper').textContent=activeTampered?'Restore proof':'Alter one byte'
  if(activeTampered){
   $('detail').textContent='Altered proof remains active and invalid. Fix or clear the expected hash, or click Restore proof.'
  }
  return
 }
 resetExpectedNote()
 if(activePkg){
  // Preserve tampered state across expected-hash edits; only Restore proof resets it
  run(activePkg,activeTampered,activeSource)
 }else{
  $('tamper').disabled=true
  $('tamper').textContent='Alter one byte'
  renderReadyVisuals()
 }
}

$('expectedHash').addEventListener('input',invalidateOnInputChange)
$('mode').onchange=()=>{
 const v=$('mode').value
 if(!v)ready()
 else if(v==='direct'){removeFileOption();run(direct,false,'direct')}
 else if(v==='ancestry'){removeFileOption();run(ancestry,false,'ancestry')}
 else if(v==='file'){
  if(activeSource==='file'&&activePkg)run(activePkg,false,'file')
  else ready()
 }
}
$('sample').onclick=()=>{
 removeFileOption()
 $('mode').value='direct'
 run(direct,false,'direct')
 if(innerWidth<=850)document.querySelector('.art').scrollIntoView({behavior:reduce.matches?'instant':'smooth'})
}
$('tamper').onclick=()=>{
 if(!activePkg)return
 run(activePkg,!activeTampered,activeSource)
}
$('reset').onclick=ready
$('open').onclick=()=>$('file').click()
$('file').addEventListener('cancel',()=>fail('cancelled'))
$('file').onchange=async e=>{
 const file=e.target.files?.[0]
 e.target.value=''
 if(!file)return fail('cancelled')
 const seq=++opId
 clearView(false)
 $('mode').value=''
 seal('CHECKING')
 try{
  if(file.size>MAX_PROOF_BYTES){
   return fail('oversize',undefined,`File size (${file.size.toLocaleString()} bytes) exceeds the 10 MiB safety limit.`)
  }
  const text=await file.text()
  if(seq!==opId)return
  const p=JSON.parse(text)
  if(seq!==opId)return
  if(!p||typeof p!=='object'||Array.isArray(p)){
   return fail('malformed')
  }
  if(!$('mode').querySelector('[value=file]'))$('mode').add(new Option('Imported','file'))
  $('mode').value='file'
  await run(p,false,'file')
 }catch{
  if(seq===opId){
   fail('malformed',undefined,'File could not be parsed as valid JSON. Choose a Witness transaction proof file up to 10 MiB.')
  }
 }
}
$('save').onclick=async ()=>{
 if(!activePkg||!activeVerified||activeTampered)return
 const exportSeq=opId
 const exp=getValidatedExpectedHash()
 const expectedTarget=exp.provided&&exp.valid?exp.value:activePkg?.tx_hash
 // 1. Verify ORIGINAL evidence before sanitization (never repair invalid proofs).
 const origRes=await verifyTransactionFinalityStrict(activePkg,expectedTarget)
 if(exportSeq!==opId)return
 if(!origRes.valid){
  fail('malformed',undefined,'Export blocked: original proof failed independent verification.')
  return
 }
 // 2. Sanitize non-authenticated metadata only and verify sanitized output independently.
 let sanitized
 try{
  sanitized=sanitizeTransactionEvidencePackage(activePkg)
 }catch{
  if(exportSeq===opId)fail('malformed',undefined,'Export blocked: proof failed strict export sanitization.')
  return
 }
 const verifyRes=await verifyTransactionFinalityStrict(sanitized,origRes.verified_transaction_hash)
 if(exportSeq!==opId)return
 if(!verifyRes.valid){
  fail('malformed',undefined,'Export blocked: sanitized proof failed independent verification.')
  return
 }
 const a=document.createElement('a')
 a.href=URL.createObjectURL(new Blob([JSON.stringify(sanitized,null,2)],{type:'application/json'}))
 a.download='witness-proof.json'
 a.click()
 setTimeout(()=>URL.revokeObjectURL(a.href),1000)
}
let lastTrigger=null
$('info').onclick=$('trust').onclick=e=>{lastTrigger=e.currentTarget;$('modal').showModal()}
$('close').onclick=()=>$('modal').close()
$('modal').onclose=()=>{if(lastTrigger){lastTrigger.focus();lastTrigger=null}}

ready()

const track=document.querySelector('.track')
const techs=[
 ['qms','QMS Network','Testnet 2 provides the signed finality proofs.'],
 ['ethereum','ethereum','Witness verifies Ethereum-compatible blocks and receipts.'],
 ['ethjs','EthereumJS','Decodes transactions and verifies Merkle Patricia proofs.'],
 ['noble','noble','Verifies ML-DSA-44 and Ed25519 signatures.'],
 ['nodedotjs','Node.js','Runs the Witness SDK and command-line tools.'],
 ['typescript','TypeScript','Provides type definitions for SDK integrations.'],
 ['reth','Reth','Supplies execution data and account proofs.'],
 ['docker','docker','Runs the local nodes used to collect evidence.']
]
for(let i=0;i<2;i++){
 const group=document.createElement('div');group.className='logos';if(i)group.setAttribute('aria-hidden','true')
 for(const [key,name,desc] of techs){
  const item=document.createElement('span');item.className='tech '+key
  if(!i)item.tabIndex=0
  if(key!=='noble'){const img=new Image();img.src='marks/'+key+(['reth','ethjs'].includes(key)?'.png':'.svg');img.alt='';item.append(img)}
  item.append(name)
  item.onpointerenter=item.onfocus=item.onclick=()=>{$('role').textContent=name+' · '+desc}
  item.onpointerleave=item.onblur=()=>{$('role').textContent=''}
  group.append(item)
 }
 track.append(group)
}
$('motion').onclick=()=>{
 const paused=document.body.classList.toggle('paused')
 $('motion').setAttribute('aria-pressed',String(paused))
 $('motion').textContent=paused?'▷ Resume motion':'Ⅱ Pause motion'
}
