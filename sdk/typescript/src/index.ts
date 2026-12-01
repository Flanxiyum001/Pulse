/** Pulse v1 participant SDK for trusted Node.js applications, not browsers. */
import { createHash, createPublicKey, sign, type KeyObject } from "node:crypto";
import * as http from "node:http";
import * as https from "node:https";

export type Claim = { label: "human_like" | "needs_review" | "uncertain"; score_bps: number | null; policy_sha256: string };
export type Challenge = { version: 1; key_id: string; session_id: string; nonce: string; issued_at: number; expires_at: number };
export type Verdict = { valid: boolean; reason: string };
export class SDKError extends Error {}
const hex = (v: unknown, n: number): v is string => typeof v === "string" && v.length === n && /^[0-9a-f]+$/.test(v);
const session = (v: unknown): v is string => typeof v === "string" && v.length >= 1 && v.length <= 128 && !/[^A-Za-z0-9_-]/.test(v);
const credentialOK = (v: unknown): v is string => typeof v === "string" && v.length >= 32 && v.length <= 256 && !/[^A-Za-z0-9_-]/.test(v);
function shape(v: unknown, keys: string[]): v is Record<string, unknown> {
  return !!v && typeof v === "object" && !Array.isArray(v) &&
    Object.keys(v).length === keys.length && keys.every(k => Object.hasOwn(v, k));
}
function integer(v: unknown): v is number { return typeof v === "number" && Number.isSafeInteger(v); }
function checkChallenge(v: unknown): asserts v is Challenge {
  if (!shape(v, ["version","key_id","session_id","nonce","issued_at","expires_at"]) ||
      v.version !== 1 || !hex(v.key_id,64) || !hex(v.nonce,64) || !session(v.session_id) ||
      !integer(v.issued_at) || !integer(v.expires_at) ||
      v.issued_at < 0 || v.expires_at <= v.issued_at || v.expires_at-v.issued_at > 120)
    throw new SDKError("Invalid challenge");
}
function checkClaim(v: unknown): asserts v is Claim {
  if (!shape(v, ["label","score_bps","policy_sha256"]) ||
      !["human_like","needs_review","uncertain"].includes(v.label as string) || !hex(v.policy_sha256,64) ||
      !(v.score_bps === null ? v.label === "uncertain" : integer(v.score_bps) && v.score_bps >= 0 && v.score_bps <= 10000))
    throw new SDKError("Invalid claim");
}
export function keyId(key: KeyObject): string {
  if (key.type !== "private" || key.asymmetricKeyType !== "ed25519") throw new SDKError("Ed25519 private key required");
  const raw = createPublicKey(key).export({format:"jwk"}).x;
  if (!raw) throw new SDKError("Invalid public key");
  return createHash("sha256").update(Buffer.from(raw,"base64url")).digest("hex");
}
export function signClaim(key: KeyObject, c: Challenge, q: Claim) {
  checkChallenge(c); checkClaim(q);
  if (c.key_id !== keyId(key)) throw new SDKError("Challenge key mismatch");
  // Only validated ASCII strings, safe integers, and null. Explicit lexicographic order matches Python.
  const challenge = { expires_at:c.expires_at, issued_at:c.issued_at, key_id:c.key_id,
    nonce:c.nonce, session_id:c.session_id, version:c.version };
  const claim = { label:q.label, policy_sha256:q.policy_sha256, score_bps:q.score_bps };
  const bytes = Buffer.concat([Buffer.from("Pulse/session-attestation/v1\0","ascii"),
    Buffer.from(JSON.stringify({challenge,claim}),"ascii")]);
  return {challenge, claim, signature:sign(null,bytes,key).toString("hex")};
}
export interface Options {
  origin: string; sessionId: string; key: KeyObject; credential: string;
  allowLoopbackHttp?: boolean; ca?: string | Buffer; timeoutMs?: number;
}
export class Client {
  readonly #url: URL;
  readonly #key: KeyObject;
  readonly #credential: string;
  readonly #ca?: string | Buffer;
  readonly #timeout: number;
  readonly sessionId: string;
  readonly keyId: string;
  constructor(o: Options) {
    if (!/^https?:\/\/[A-Za-z0-9.-]+(?::[0-9]{1,5})?\/?$/.test(o.origin) || /[\r\n]/.test(o.origin))
      throw new SDKError("Use an HTTP(S) origin only");
    this.#url = new URL(o.origin);
    if (this.#url.protocol !== "https:" &&
        !(o.allowLoopbackHttp === true && /^http:\/\/127\.0\.0\.1(?::[0-9]{1,5})?\/?$/.test(o.origin)))
      throw new SDKError("HTTPS required");
    if (this.#url.port === "0" || !session(o.sessionId) || !credentialOK(o.credential))
      throw new SDKError("Invalid session, port or credential");
    this.#timeout = o.timeoutMs ?? 5000;
    if (!integer(this.#timeout) || this.#timeout < 1 || this.#timeout > 30000) throw new SDKError("Invalid timeout");
    this.#key=o.key; this.#credential=o.credential; this.#ca=o.ca;
    this.sessionId=o.sessionId; this.keyId=keyId(o.key);
  }
  private post(path: "/v1/pilot/challenges" | "/v1/pilot/verify", body: object): Promise<unknown> {
    return new Promise((resolve,reject) => {
      const raw=Buffer.from(JSON.stringify(body),"utf8");
      const secure=this.#url.protocol === "https:";
      const request=(secure?https:http).request(this.#url, {
        path, method:"POST", headers:{"Authorization":"Bearer "+this.#credential,
          "Content-Type":"application/json","Content-Length":raw.length,"Connection":"close"},
        ...(secure ? {rejectUnauthorized:true,ca:this.#ca} : {}),
      }, res => {
        const chunks: Buffer[]=[];
        let size=0;
        if(res.statusCode !== (path.endsWith("/challenges")?201:200) ||
           res.headers["content-type"]?.split(";")[0]?.trim() !== "application/json") {
          res.destroy(); reject(new SDKError("Unexpected verification HTTP response")); return;
        }
        res.on("error",()=>reject(new SDKError("Verification response failed")));
        res.on("aborted",()=>reject(new SDKError("Verification response interrupted")));
        res.on("data",(part:Buffer)=>{
          size+=part.length;
          if(size>8192){res.destroy();request.destroy();reject(new SDKError("Response exceeds size limit"));}
          else chunks.push(part);
        });
        res.on("end",()=>{try{resolve(JSON.parse(Buffer.concat(chunks).toString("utf8")));}
          catch{reject(new SDKError("Invalid JSON response"));}});
      });
      const timer=setTimeout(()=>request.destroy(new SDKError("Verification timeout")),this.#timeout);
      request.on("close",()=>clearTimeout(timer));
      request.on("error",()=>reject(new SDKError("Verification transport failed")));
      request.end(raw);
    });
  }
  async submitClaim(claim: Claim, consent: boolean): Promise<Verdict> {
    if(consent !== true) throw new SDKError("Explicit consent required");
    checkClaim(claim);
    const snapshot: Claim={label:claim.label,score_bps:claim.score_bps,policy_sha256:claim.policy_sha256};
    const ctx={session_id:this.sessionId,key_id:this.keyId};
    const challenge=await this.post("/v1/pilot/challenges",ctx);
    checkChallenge(challenge);
    if(challenge.session_id!==this.sessionId || challenge.key_id!==this.keyId) throw new SDKError("Challenge context mismatch");
    const result=await this.post("/v1/pilot/verify",{...ctx,envelope:signClaim(this.#key,challenge,snapshot)});
    if(!shape(result,["valid","reason"]) || typeof result.valid!=="boolean" ||
       typeof result.reason!=="string" || result.reason.length>64 || !/^[a-z_]+$/.test(result.reason) ||
       result.valid !== (result.reason==="ok")) throw new SDKError("Invalid verification response");
    return {valid:result.valid,reason:result.reason};
  }
}
