import assert from "node:assert/strict";
import {createPrivateKey} from "node:crypto";
import {readFileSync} from "node:fs";
import {spawn} from "node:child_process";
import {createInterface} from "node:readline";
import {once} from "node:events";
import {test} from "node:test";
import {Client,keyId,signClaim,SDKError} from "../dist/index.js";

const fixture=JSON.parse(readFileSync(new URL("../../../tests/fixtures/attestation-v1.json",import.meta.url),"utf8"));
const key=createPrivateKey({format:"der",type:"pkcs8",key:Buffer.concat([
  Buffer.from("302e020100300506032b657004220420","hex"),Buffer.from(fixture.seed_hex,"hex")])});
const options={origin:"https://example.com",sessionId:"sdk-vector",key,credential:"a".repeat(32)};

test("matches Python Ed25519 signature vector",()=>{
  assert.equal(keyId(key),fixture.challenge.key_id);
  assert.equal(signClaim(key,fixture.challenge,fixture.claim).signature,fixture.signature);
});
test("rejects malformed claims and wrong signing key",()=>{
  assert.throws(()=>signClaim(key,fixture.challenge,{...fixture.claim,score_bps:Infinity}),SDKError);
  assert.throws(()=>signClaim(key,{...fixture.challenge,key_id:"0".repeat(64)},fixture.claim),SDKError);
});
test("validates origins",()=>{
  for(const origin of ["http://127.0.0.1","http://example.com","https://user@example.com","https://example.com/a","https://example.com?x=1"])
    assert.throws(()=>new Client({...options,origin}),SDKError);
  assert.throws(()=>new Client({...options,origin:"http://example.com",allowLoopbackHttp:true}),SDKError);
});
test("requires consent",async()=>{
  await assert.rejects(new Client(options).submitClaim(fixture.claim,false),SDKError);
});
test("interoperates with actual Python API (TLS when configured)",{timeout:20000},async()=>{
  const child=spawn(process.env.PYTHON || "python",["-u","-m","tests.sdk_server"],
    {cwd:new URL("../../../",import.meta.url),stdio:["ignore","pipe","inherit"]});
  const lines=createInterface({input:child.stdout});
  try{
    const info=await Promise.race([
      once(lines,"line").then(([line])=>JSON.parse(line)),
      once(child,"exit").then(()=>{throw new Error("Fixture server exited");}),
      new Promise((_,reject)=>{const t=setTimeout(()=>reject(new Error("Fixture startup timed out")),8000);t.unref();})
    ]);
    const config={...options,...info};
    if(info.origin.startsWith("https:")){
      await assert.rejects(new Client(config).submitClaim(fixture.claim,true),SDKError);
      config.ca=readFileSync(process.env.SDK_CERT);
    }else config.allowLoopbackHttp=true;
    const client=new Client(config);
    assert.deepEqual(await client.submitClaim(fixture.claim,true),{valid:true,reason:"ok"});
    assert.deepEqual(await client.submitClaim({...fixture.claim,policy_sha256:"b".repeat(64)},true),
      {valid:false,reason:"policy_not_approved"});
  }finally{
    lines.close();child.kill();
  }
});
