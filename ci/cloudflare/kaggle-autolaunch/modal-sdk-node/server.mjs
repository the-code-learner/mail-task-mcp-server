/**
 * Private Node 22 + Modal JS SDK 0.12.0 bridge.
 * No public ingress should be configured. Bind this server ONLY to a
 * Cloudflare Container service/DO, or an equivalently private network.
 * An independent shared secret authenticates every non-health request.
 */
import http from 'node:http';
import { timingSafeEqual } from 'node:crypto';
import { createModalSdkRunner,SDK_VERSION } from './runner.mjs';

const MAX_REQUEST_BYTES = 155000;
const reply = (res,code,value) => {
  const serialized=JSON.stringify(value);
  res.writeHead(code,{'Content-Type':'application/json','Cache-Control':'no-store',
    'X-Content-Type-Options':'nosniff'});
  res.end(serialized);
};
export function trustedBearer(given,expected) {
  if(typeof given!=='string' || typeof expected!=='string' ||
      expected.length<32 || !given.startsWith('Bearer '))return false;
  const a=Buffer.from(given.slice(7)), b=Buffer.from(expected);
  return a.length===b.length && timingSafeEqual(a,b);
}
async function boundedJSON(req) {
  let total=0,chunks=[];
  for await(const chunk of req) {
    total+=chunk.length;
    if(total>MAX_REQUEST_BYTES)throw new Error('request-too-large');
    chunks.push(chunk);
  }
  const value=JSON.parse(Buffer.concat(chunks).toString('utf8'));
  if(!value || typeof value!=='object' || Array.isArray(value))
    throw new Error('invalid-request-object');
  return value;
}
export function createBridgeServer({env=process.env,ModalClientFactory,
  createRunner=createModalSdkRunner}={}) {
  const expected=env.MODAL_SDK_BRIDGE_AUTH;
  if(typeof expected!=='string' || expected.length<32)
    throw new Error('modal-sdk-bridge-auth-not-configured');
  const getCtor=ModalClientFactory|| (async()=> {
    const {ModalClient} = await import('modal'); return ModalClient;
  });
  const handler=async(req,res)=>{
    try{
      if(req.method==='GET' && req.url==='/health') {
        return reply(res,200,{ok:true,backend:'node-modal-sdk',sdk:SDK_VERSION,
          gpuEnabled:false});
      }
      if(!trustedBearer(req.headers.authorization,expected))
        return reply(res,401,{error:'unauthorized'});
      const u=new URL(req.url,'http://container.internal');
      if(req.method==='POST' && u.pathname==='/v1/submit') {
        const payload=await boundedJSON(req);
        const Ctor=await getCtor();
        const runner=createRunner({ModalClient:Ctor,env,policy:{
          gpuEnabled:false,
          verifiedBudgetReservation:false
        }});
        try {
          const receipt=await runner.submit(payload);
          return reply(res,202,receipt);
        } catch(e) {
          if(e?.message==='modal-sdk-launch-uncertain' &&
             /^sb-[a-zA-Z0-9-]{3,100}$/.test(e.sandboxId||'')){
            return reply(res,202,{state:'UNCERTAIN',sandboxId:e.sandboxId});
          }
          if(e?.message?.startsWith('modal-sdk-denied:')||
             e?.message?.startsWith('modal-sdk-credentials-unavailable:'))
            return reply(res,422,{error:e.message});
          // Do not surface remote transport details, source, or credentials.
          return reply(res,503,{error:'modal-sdk-provider-unavailable'});
        }
      }
      if(req.method==='GET' && u.pathname==='/v1/status') {
        const Ctor=await getCtor();
        const runner=createRunner({ModalClient:Ctor,env});
        const receipt=await runner.status({
          workspace:u.searchParams.get('workspace'),
          sandboxId:u.searchParams.get('sandboxId'),
        });
        return reply(res,200,receipt);
      }
      return reply(res,404,{error:'not-found'});
    }catch(e){
      if(e?.message==='request-too-large')
        return reply(res,413,{error:'request-too-large'});
      if(e instanceof SyntaxError)
        return reply(res,400,{error:'invalid-json'});
      // Do not log request bodies, tokens, private source, or SDK errors.
      return reply(res,503,{error:'bridge-unavailable'});
    }
  };
  return http.createServer(handler);
}

if (process.argv[1] && import.meta.url === new URL('file://' + process.argv[1]).href){
  const server=createBridgeServer();
  const port=Number(process.env.PORT||8080);
  server.listen(port,process.env.BIND_HOST||'0.0.0.0',
    ()=>console.info('Modal SDK private bridge listening on port',port));
}
