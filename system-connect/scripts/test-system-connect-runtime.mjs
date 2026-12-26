import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPair, exportJWK, SignJWT, createLocalJWKSet } from 'jose';
import { mkdtemp, writeFile, mkdir, rm } from 'node:fs/promises';
import { request } from 'node:http';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { startSystemConnect } from 'system-connect';
import { createCloudflareAccessAuthorizer } from 'system-connect/access';

const issuer = 'https://test-team.cloudflareaccess.com';
const aud = 'a'.repeat(64);
const host = 'mcp.example.com';
const subject = 'approved-user';
const config = { port: 0, deviceId: 'fixture', access: {
  teamDomain: issuer, applicationAudience: aud, resource: 'https://' + host + '/mcp',
  grants: { [subject]: ['list_devices', 'read_file'], 'discover-user': ['list_devices'] },
  allowedOrigins: ['https://approved.example.com'],
} };
const keys = await generateKeyPair('RS256');
const jwk = { ...await exportJWK(keys.publicKey), kid: 'test', alg: 'RS256', use: 'sig' };
const keySet = createLocalJWKSet({ keys: [jwk] });
const now = Math.floor(Date.now()/1000);
async function token(overrides = {}, key = keys.privateKey) {
  return new SignJWT({ iss: issuer, aud: [aud], sub: subject, type: 'app',
    email: 'user@example.com', exp: now+300, iat: now, nbf: now-1, ...overrides })
    .setProtectedHeader({ alg: 'RS256', kid: 'test' }).sign(key);
}
function rpc(port, method, params, headers = {}, options = {}) {
  const body = JSON.stringify({ jsonrpc: '2.0', id: 1, method, params });
  return new Promise((resolve,reject) => {
    const req = request({ hostname:'127.0.0.1', port, path: options.path ?? '/mcp',
      method: 'POST', headers: { Host:host, 'Content-Type':'application/json',
        'Content-Length':Buffer.byteLength(body), ...headers } }, res => {
      const chunks=[];res.on('data', c=>chunks.push(c));res.on('end',()=>{
        resolve({ status:res.statusCode, body:JSON.parse(Buffer.concat(chunks)) });
      });
    });
    req.on('error',reject);req.end(body);
  });
}
test('Access runtime authenticates signed app assertions and exposes only scoped tools', async t => {
  const root=await mkdtemp(path.join(tmpdir(),'system-connect-runtime-'));
  t.after(()=>rm(root,{recursive:true,force:true}));
  const workspace=path.join(root,'approved');
  await mkdir(workspace);
  await writeFile(path.join(workspace,'safe.txt'),'fixture contents');
  await writeFile(path.join(root,'outside.txt'),'outside');
  const runtime=await startSystemConnect({...config,workspace},{keySet});
  t.after(()=>runtime.close());
  const port=runtime.address.port;
  assert.equal(runtime.address.address,'127.0.0.1');
  const valid=await token();
  const headers={'Cf-Access-Jwt-Assertion':valid,Authorization:'Bearer oauth:opaque',
    'X-Forwarded-Proto':'https'};
  const init=await rpc(port,'initialize',{protocolVersion:'2025-11-25'},headers);
  assert.equal(init.status,200);
  assert.equal(init.body.result.protocolVersion,'2025-11-25');
  const tools=await rpc(port,'tools/list',{},headers);
  assert.deepEqual(tools.body.result.tools.map(x=>x.name).sort(),['list_devices','read_file']);
  const read=await rpc(port,'tools/call',{name:'read_file',arguments:{deviceId:'fixture',path:'safe.txt'}},headers);
  assert.equal(read.status,200);
  assert.equal(JSON.parse(read.body.result.content[0].text).content,'fixture contents');
  const outside=await rpc(port,'tools/call',{name:'read_file',arguments:{deviceId:'fixture',path:'../outside.txt'}},headers);
  assert.equal(outside.body.result.isError,true);
  const wrongDevice=await rpc(port,'tools/call',{name:'read_file',arguments:{deviceId:'other',path:'safe.txt'}},headers);
  assert.equal(wrongDevice.status,403);
  const command=await rpc(port,'tools/call',{name:'run_command',arguments:{}},headers);
  assert.equal(command.body.result.isError,true);
  for(const bad of [
    await token({aud:['b'.repeat(64)]}),await token({iss:'https://other.cloudflareaccess.com'}),
    await token({exp:now-1}),await token({nbf:now+60}),await token({iat:now+60}),
    await token({type:'org'}),await token({email:''}),await token({sub:'unknown'}),
    await token({},(await generateKeyPair('RS256')).privateKey),
  ]) {
    const result=await rpc(port,'tools/list',{}, {'Cf-Access-Jwt-Assertion':bad});
    assert.ok([401,403].includes(result.status));
  }
  assert.equal((await rpc(port,'tools/list',{}, {Authorization:'Bearer '+valid})).status,401);
  assert.equal((await rpc(port,'tools/list',{}, {...headers,Host:'127.0.0.1:'+port})).status,403);
  assert.equal((await rpc(port,'tools/list',{}, {...headers,Origin:'https://evil.example.com'})).status,403);
  const duplicate=await rpc(port,'tools/list',{}, {'Cf-Access-Jwt-Assertion':[valid,valid]});
  assert.equal(duplicate.status,401);
  const discoverHeaders={'Cf-Access-Jwt-Assertion':await token({sub:'discover-user'})};
  const discover=await rpc(port,'tools/list',{},discoverHeaders);
  assert.deepEqual(discover.body.result.tools.map(x=>x.name),['list_devices']);
  const denied=await rpc(port,'tools/call',{name:'read_file',arguments:{deviceId:'fixture',path:'safe.txt'}},discoverHeaders);
  assert.equal(denied.status,403);
  await runtime.close();
  assert.deepEqual(await runtime.closed,{unexpected:false});
  await runtime.close();
});
test('invalid or overbroad Access configuration fails closed', () => {
  for (const changes of [{teamDomain:'https://evil.example.com'},
    {applicationAudience:'bad'}, {resource:'http://mcp.example.com/mcp'},
    {grants:{}},{grants:{[subject]:['run_command']}},{allowedOrigins:['*']}]) {
    assert.throws(()=>createCloudflareAccessAuthorizer({...config.access,...changes,deviceId:'fixture',keySet}));
  }
});
