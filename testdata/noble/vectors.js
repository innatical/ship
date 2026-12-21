// Regenerate with @noble/post-quantum 0.7.1 installed: bun testdata/noble/vectors.js > testdata/noble/vectors.json
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

const seed = Uint8Array.from({ length: 32 }, (_, i) => i);
const { publicKey, secretKey } = ml_dsa65.keygen(seed);
const b64 = (bytes) => Buffer.from(bytes).toString("base64");
const vectors = ["example-app/v1\n", "example-org/release/v1\n"].map((context) => {
  const data = new TextEncoder().encode(`{"schema":1,"name":"app","version":"1.2.3"}\n`);
  const message = new Uint8Array([...new TextEncoder().encode(context), ...data]);
  return {
    context,
    data: b64(data),
    deterministic: b64(ml_dsa65.sign(message, secretKey, { extraEntropy: false })),
    hedged: b64(ml_dsa65.sign(message, secretKey)),
  };
});
console.log(JSON.stringify({ seed: Buffer.from(seed).toString("base64url"), publicKey: b64(publicKey), vectors }, null, 2));
