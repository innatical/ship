// Regenerate with @noble/ciphers and @noble/hashes 2.x installed: bun testdata/private/vectors.js > testdata/private/vectors.json
import { xchacha20poly1305 } from "@noble/ciphers/chacha.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";

const CHUNK = 65536;
const hex = (bytes) => Buffer.from(bytes).toString("hex");
const secret = Uint8Array.from({ length: 32 }, (_, i) => i);
const name = "example-app";
const build = "AAECAwQFBgcICQoLDA0ODw";
const info = new TextEncoder().encode(`innship/content/v1\n${name}\n${build}`);
const key = hkdf(sha256, secret, undefined, info, 32);
const prefix = Uint8Array.from({ length: 19 }, (_, i) => 0xa0 + i);

function seal(plaintext) {
  const parts = [];
  const count = Math.max(1, Math.ceil(plaintext.length / CHUNK));
  for (let i = 0; i < count; i++) {
    const nonce = new Uint8Array(24);
    nonce.set(prefix);
    new DataView(nonce.buffer).setUint32(19, i);
    nonce[23] = i === count - 1 ? 1 : 0;
    parts.push(xchacha20poly1305(key, nonce).encrypt(plaintext.subarray(i * CHUNK, (i + 1) * CHUNK)));
  }
  return Buffer.concat(parts);
}

const pattern = (size) => Uint8Array.from({ length: size }, (_, i) => i % 251);
const vectors = [0, 5, CHUNK, CHUNK + 3].map((size) => {
  const sealed = seal(pattern(size));
  return { size, sealedSize: sealed.length, sealedSha256: hex(sha256(sealed)), sealed: size <= 5 ? hex(sealed) : undefined };
});
console.log(JSON.stringify({ secret: hex(secret), name, build, key: hex(key), prefix: hex(prefix), vectors }, null, 2));
