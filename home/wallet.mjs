const PREF_KEY='qms_witness_wallet_pref_v1'
const QMS_CHAIN='19480'

const address=x=>typeof x==='string' && /^0x[0-9a-f]{40}$/i.test(x) ? x.toLowerCase() : ''
const cleanLabel=v=>{
 if(typeof v!=='string')return 'Browser wallet'
 const cleaned=v.replace(/[\u0000-\u001f\u007f]+/g,' ').trim().slice(0,45)
 return cleaned||'Browser wallet'
}
const cleanId=v=>{
 if(typeof v!=='string')return ''
 return v.replace(/[\u0000-\u001f\u007f]+/g,'').trim().slice(0,120)
}
const normalizeChainId=value=>{
 if(typeof value==='string'){
  if(!/^0x[0-9a-f]{1,64}$/i.test(value))return ''
  const id=BigInt(value)
  return id>0n?String(id):''
 }
 if(typeof value==='number'&&Number.isSafeInteger(value)&&value>0)return String(value)
 return ''
}
const snapshot=s=>s?{...s}:null

function removeEventListenerCompat(provider,key,handle){
 try{
  if(typeof provider.removeListener==='function')provider.removeListener(key,handle)
  else if(typeof provider.off==='function')provider.off(key,handle)
 }catch{}
}

function readPref(storage){
 try{
  const raw=storage?.getItem?.(PREF_KEY)
  if(!raw)return null
  const parsed=JSON.parse(raw)
  if(!parsed||typeof parsed!=='object')return null
  if(parsed.mode==='disconnected')return {mode:'disconnected'}
  if(parsed.mode==='authorized'&&typeof parsed.providerId==='string'){
   const providerId=cleanId(parsed.providerId)
   if(providerId)return {mode:'authorized',providerId}
  }
  return null
 }catch{return null}
}
function writePref(storage,pref){
 try{
  if(!pref)storage?.removeItem?.(PREF_KEY)
  else storage?.setItem?.(PREF_KEY,JSON.stringify(pref))
 }catch{}
}

export function walletSession(render){
 let epoch=0,syncSeq=0,acctSeq=0,chainSeq=0
 let cleanup=[],session=null,activeProvider=null

 function emit(message='',busy=false){
  render(snapshot(session),message,busy)
 }
 function stop(message=''){
  ++epoch
  ++syncSeq
  activeProvider=null
  for(const off of cleanup.splice(0))try{off()}catch{}
  session=null
  render(null,message)
 }
 function watch(value){
  if(typeof value!=='string')return false
  const account=address(value.trim())
  if(!account)return false
  stop()
  session={account,manual:true}
  emit()
  return true
 }
 function attachListeners(provider,token){
  const on=(key,callback)=>{
   if(typeof provider.on!=='function')return
   const handle=value=>{
    if(token!==epoch||activeProvider!==provider)return
    callback(value)
   }
   provider.on(key,handle)
   cleanup.push(()=>removeEventListenerCompat(provider,key,handle))
  }
  on('disconnect',()=>stop('Wallet disconnected locally.'))
  on('accountsChanged',list=>{
   ++acctSeq
   if(!Array.isArray(list)||!address(list[0]))return stop('Account access ended or wallet was locked.')
   session.account=address(list[0])
   emit()
  })
  on('chainChanged',value=>{
   ++chainSeq
   const chain=normalizeChainId(value)
   if(!chain)return stop('Could not read the wallet network.')
   session.chain=chain
   emit()
  })
 }
 async function finishChain(provider,token,chainBefore,silentOnError){
  let chainRaw
  try{
   chainRaw=await provider.request({method:'eth_chainId'})
  }catch(error){
   if(token!==epoch||activeProvider!==provider)return false
   if(chainSeq!==chainBefore&&session?.chain)return true
   const code=error?.code
   const msg=silentOnError?'':code===4900?'Wallet disconnected locally.':code===4901?'Wallet is disconnected from the current network.':'Could not read the wallet network.'
   stop(msg)
   return false
  }
  if(token!==epoch||activeProvider!==provider)return false
  if(chainSeq!==chainBefore){
   if(session?.chain)return true
   stop(silentOnError?'':'Could not read the wallet network.')
   return false
  }
  const chain=normalizeChainId(chainRaw)
  if(!chain){
   stop(silentOnError?'':'Could not read the wallet network.')
   return false
  }
  session.chain=chain
  ++chainSeq
  emit()
  return true
 }
 async function connect(provider,name,meta){
  stop()
  const safeName=cleanLabel(name)
  if(!provider||typeof provider.request!=='function'){
   stop('Wallet provider is unavailable.')
   return false
  }
  const token=epoch
  activeProvider=provider
  render(null,'Approve address access in your wallet.',true)
  try{
   const accounts=await provider.request({method:'eth_requestAccounts'})
   if(token!==epoch||activeProvider!==provider)return false
   if(!Array.isArray(accounts)||!address(accounts[0])){
    stop('No account selected or wallet is locked.')
    return false
   }
   const providerId=cleanId(meta?.id)
   session={account:address(accounts[0]),name:safeName,...(providerId?{providerId}:{})}
   attachListeners(provider,token)
   const chainBefore=chainSeq
   return await finishChain(provider,token,chainBefore,false)
  }catch(error){
   if(token!==epoch||activeProvider!==provider)return false
   const code=error?.code
   if(code===4001)stop('Connection cancelled in wallet.')
   else if(code===-32002)stop('Open the pending request in your wallet.')
   else if(code===4100)stop('Account access is not authorized in your wallet.')
   else stop('Connection unavailable. Try again or enter a public address.')
   return false
  }
 }
 async function restore(provider,name,meta){
  stop()
  if(!provider||typeof provider.request!=='function')return false
  const safeName=cleanLabel(name)
  const token=epoch
  activeProvider=provider
  try{
   const accounts=await provider.request({method:'eth_accounts'})
   if(token!==epoch||activeProvider!==provider)return false
   if(!Array.isArray(accounts)||!address(accounts[0])){
    stop()
    return false
   }
   const providerId=cleanId(meta?.id)
   session={account:address(accounts[0]),name:safeName,...(providerId?{providerId}:{})}
   attachListeners(provider,token)
   const chainBefore=chainSeq
   return await finishChain(provider,token,chainBefore,true)
  }catch{
   if(token!==epoch||activeProvider!==provider)return false
   stop()
   return false
  }
 }
 async function sync(){
  if(!session||session.manual||!activeProvider||typeof activeProvider.request!=='function')return false
  const provider=activeProvider,token=epoch,seq=++syncSeq
  const acctBefore=acctSeq,chainBefore=chainSeq
  let accounts,chainRaw
  try{
   [accounts,chainRaw]=await Promise.all([
    provider.request({method:'eth_accounts'}),
    provider.request({method:'eth_chainId'})
   ])
  }catch(error){
   if(token!==epoch||activeProvider!==provider||seq!==syncSeq)return false
   const code=error?.code
   if(code===4100)stop('Account access is not authorized in your wallet.')
   else if(code===4900)stop('Wallet disconnected locally.')
   else if(code===4901)stop('Wallet is disconnected from the current network.')
   else stop('Could not verify wallet connection.')
   return false
  }
  if(token!==epoch||activeProvider!==provider||seq!==syncSeq||!session||session.manual)return false
  let changed=false
  if(acctSeq===acctBefore){
   if(!Array.isArray(accounts)||!address(accounts[0])){
    stop('Account access ended or wallet was locked.')
    return false
   }
   const nextAcct=address(accounts[0])
   ++acctSeq
   if(nextAcct!==session.account){
    session.account=nextAcct
    changed=true
   }
  }
  if(chainSeq===chainBefore){
   const nextChain=normalizeChainId(chainRaw)
   if(!nextChain){
    stop('Could not read the wallet network.')
    return false
   }
   ++chainSeq
   if(nextChain!==session.chain){
    session.chain=nextChain
    changed=true
   }
  }
  if(changed)emit()
  return changed
 }
 return {watch,connect,restore,sync,stop}
}

export function compare(session,tx){
 if(!session)return ''
 if(!session.manual&&!session.chain)return 'Checking wallet network… Address comparison paused.'
 if(!session.manual&&session.chain!==QMS_CHAIN)return 'Wrong network · Select QMS Testnet 2 (19480 / 0x4c18) in your wallet. Address comparison paused.'
 if(!tx)return 'Verify a proof to compare the transaction sender and outer destination.'
 if(!tx.sender)return 'Sender unavailable for this proof.'
 const from=tx.sender===session.account
 const isCreation=tx.isContractCreation===true||(tx.to===null||tx.to===undefined)
 if(isCreation){
  return from
   ?'Address matches the transaction sender. (Contract creation: no outer destination.)'
   :'No match with the transaction sender. (Contract creation: no outer destination.)'
 }
 const to=tx.to===session.account
 if(from&&to)return 'Address matches both sender and outer destination (distinct from token recipients).'
 if(from)return 'Address matches the transaction sender (outer destination is a different address).'
 if(to)return 'Address matches the outer transaction destination (distinct from token/ERC-20 recipients).'
 return 'No match with the transaction sender or outer destination.'
}

export function mountWallet(){
 const el=id=>document.getElementById(id)
 const modal=el('wallet'),options=el('providers'),button=el('walletButton'),input=el('publicAddress')
 const storage=(()=>{try{return window.localStorage}catch{return null}})()
 const wallets=new Map()
 const seenUuids=new Set()
 const seenRdns=new Set()
 const savedPref=readPref(storage)
 let selected=null,proof=null,pending=false,userActed=false,restoreAttempted=false,legacyTimer=null,lastFocus=null,connectSeq=0

 function clearLegacyTimer(){
  if(legacyTimer!==null){clearTimeout(legacyTimer);legacyTimer=null}
 }
 function compareNow(){
  el('match').hidden=!selected
  el('match').textContent=selected?(selected.manual?'Watch only':'Wallet')+' · '+compare(selected,proof):''
  el('comparison').textContent=compare(selected,proof)
 }
 function render(s,message='',busy=false){
  selected=s;pending=busy
  const isOk=!!(s&&!s.manual&&s.chain===QMS_CHAIN)
  const isWrong=!!(s&&!s.manual&&s.chain&&s.chain!==QMS_CHAIN)
  const isPendingChain=!!(s&&!s.manual&&!s.chain)
  const shortAddr=s?s.account.slice(0,6)+'…'+s.account.slice(-4):''
  el('walletStatus').textContent=message
  el('choose').hidden=!!s||busy
  el('accountView').hidden=!s
  el('detach').hidden=!s&&!busy
  el('detach').textContent=busy?'Cancel':s?.manual?'Remove address':'Disconnect locally'
  el('walletLabel').textContent=s?(isWrong?shortAddr+' · Wrong net':isPendingChain?shortAddr+' · …':shortAddr):busy?'Connecting…':'Connect wallet'
  button.dataset.status=s?(s.manual?'watch':isOk?'ok':isWrong?'wrong':'pending'):''
  button.setAttribute('aria-label',s?(s.manual?'Watch-only address '+shortAddr:isOk?'Connected '+shortAddr+' on QMS Testnet 2':isWrong?'Wrong network, address '+shortAddr+' on chain '+s.chain:'Checking network for '+shortAddr):'Connect wallet')
  el('account').textContent=s?.account||''
  el('walletNetwork').textContent=!s?'':s.manual?'Watch only · QMS Testnet 2':s.name+' · '+(isOk?'QMS Testnet 2 (19480)':isWrong?'Wrong network (Chain '+s.chain+')':'Checking network…')
  input.value=''
  compareNow()
 }
 const session=walletSession(render)
 async function handleConnect(provider,meta){
  userActed=true
  clearLegacyTimer()
  const mySeq=++connectSeq
  const ok=await session.connect(provider,meta.name,meta)
  if(mySeq!==connectSeq)return
  if(ok&&selected&&!selected.manual&&selected.providerId===meta.id){
   writePref(storage,{mode:'authorized',providerId:meta.id})
  }else if(!ok){
   writePref(storage,{mode:'disconnected'})
  }
 }
 async function maybeAutoRestore(provider,meta){
  if(userActed||restoreAttempted||selected||pending)return
  if(savedPref?.mode!=='authorized'||savedPref.providerId!==meta.id)return
  restoreAttempted=true
  clearLegacyTimer()
  const ok=await session.restore(provider,meta.name,meta)
  if(!ok&&!userActed)writePref(storage,null)
 }
 function legacyCandidates(){
  const out=[],eth=window.ethereum
  if(!eth)return out
  if(Array.isArray(eth.providers)&&eth.providers.length){
   const seen=new Set()
   eth.providers.forEach((p,idx)=>{
    if(!p||typeof p.request!=='function'||seen.has(p))return
    seen.add(p)
    const label=cleanLabel(p.isMetaMask?'MetaMask':p.isRabby?'Rabby':'Browser wallet '+(idx+1))
    out.push([p,{name:label,id:'legacy:'+label.toLowerCase()}])
   })
  }else if(typeof eth.request==='function'){
   const label=cleanLabel(eth.isMetaMask?'MetaMask':eth.isRabby?'Rabby':'Browser wallet')
   out.push([eth,{name:label,id:'legacy:window.ethereum'}])
  }
  return out
 }
 function list(){
  options.replaceChildren()
  const available=[...wallets]
  if(!available.length)available.push(...legacyCandidates())
  for(const [provider,meta] of available){
   const b=document.createElement('button');b.type='button';b.textContent=meta.name+' ↗'
   b.onclick=()=>{void handleConnect(provider,meta)}
   options.append(b)
  }
  el('empty').hidden=!!available.length
 }
 function announce(event){
  const detail=event?.detail
  if(!detail?.provider||typeof detail.provider.request!=='function'||wallets.size>=20)return
  if(wallets.has(detail.provider))return
  const uuid=cleanId(detail.info?.uuid).slice(0,80)
  const rdns=cleanId(detail.info?.rdns).slice(0,100)
  if(uuid&&seenUuids.has(uuid))return
  if(rdns&&seenRdns.has(rdns))return
  if(uuid)seenUuids.add(uuid)
  if(rdns)seenRdns.add(rdns)
  const id=rdns?'rdns:'+rdns:uuid?'uuid:'+uuid:'legacy:window.ethereum'
  const meta={name:cleanLabel(detail.info?.name),rdns,uuid,id}
  wallets.set(detail.provider,meta)
  if(modal.open)list()
  void maybeAutoRestore(detail.provider,meta)
 }
 window.addEventListener('eip6963:announceProvider',announce)
 window.dispatchEvent(new Event('eip6963:requestProvider'))
 window.addEventListener('focus',()=>{void session.sync()})
 document.addEventListener('visibilitychange',()=>{if(document.visibilityState==='visible')void session.sync()})

 if(savedPref?.mode==='authorized'&&savedPref.providerId.startsWith('legacy:')){
  legacyTimer=setTimeout(()=>{
   legacyTimer=null
   if(userActed||restoreAttempted||selected||pending||wallets.size>0)return
   const match=legacyCandidates().find(([,meta])=>meta.id===savedPref.providerId)
   if(match)void maybeAutoRestore(match[0],match[1])
  },150)
 }

 button.onclick=()=>{
  lastFocus=button
  modal.showModal()
  window.dispatchEvent(new Event('eip6963:requestProvider'))
  list()
 }
 el('walletClose').onclick=()=>modal.close()
 modal.onclose=()=>{
  if(pending){++connectSeq;session.stop()}
  input.value=''
  if(lastFocus){lastFocus.focus();lastFocus=null}
 }
 el('detach').onclick=()=>{
  userActed=true
  ++connectSeq
  clearLegacyTimer()
  writePref(storage,{mode:'disconnected'})
  session.stop(pending?'':'Wallet disconnected locally.')
 }
 el('watchForm').onsubmit=e=>{
  e.preventDefault()
  const value=input.value
  if(session.watch(value)){
   userActed=true
   ++connectSeq
   clearLegacyTimer()
   writePref(storage,{mode:'disconnected'})
  }else{
   el('walletStatus').textContent='Enter a public address with 0x and 40 hex digits.'
  }
 }
 render(null)
 return value=>{proof=value;compareNow()}
}
