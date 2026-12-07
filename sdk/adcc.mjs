import net from 'node:net';
export async function rpc(operation,args={}){
 const path=process.env.ADCC_RPC_SOCKET,token=process.env.ADCC_RPC_TOKEN;
 if(!path||!token)throw Error('This run has no scoped network capability');
 const request=JSON.stringify({operation,token,...args})+'\n';
 if(Buffer.byteLength(request)>98304)throw Error('Request exceeds 96 KiB');
 return await new Promise((resolve,reject)=>{
  const connection=net.createConnection(path),chunks=[];let total=0,done=false;
  const fail=e=>{if(!done){done=true;connection.destroy();reject(e);}};
  connection.setTimeout(30000,()=>fail(Error('Gateway timeout')));
  connection.on('connect',()=>connection.write(request));
  connection.on('error',fail);
  connection.on('data',chunk=>{total+=chunk.length;if(total>1500000)return fail(Error('Response limit'));chunks.push(chunk);if(chunk.includes(10)){
   try{const result=JSON.parse(Buffer.concat(chunks));done=true;connection.end();result.ok?resolve(result.result):reject(Error(result.error));}catch(e){fail(e);}
  }});
  connection.on('end',()=>{if(!done)fail(Error('Incomplete gateway response'));});
 });
}
export async function http(method,url,{json,headers={},content}={}){
 const result=await rpc('http',{method,url,headers,...(json===undefined?{}:{json}),...(content===undefined?{}:{content_b64:Buffer.from(content).toString('base64')})});
 return {status:result.status,headers:result.headers,body:Buffer.from(result.body_b64,'base64')};
}
export async function tcpExchange(host,port,payload=Buffer.alloc(0),max_bytes=65536){
 const result=await rpc('tcp',{host,port,payload_b64:Buffer.from(payload).toString('base64'),max_bytes});return Buffer.from(result.data_b64,'base64');
}
export const emit=value=>console.log(JSON.stringify(value));
export const flag=value=>console.log(value);
