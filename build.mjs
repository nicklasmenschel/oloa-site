// Builds the published index.html: the launch site, encrypted behind the password gate.
// Usage: OLOA_PASSWORD='…' node build.mjs
//
// The page that gets locked is the one-file version of the launch site, written by the
// (git-ignored) site builder with its team notes switched off. Nothing readable is written here.
//
// Safety: the password must open the index.html that is already published, so a typo cannot
// silently change the password colleagues have. To change it on purpose, add OLOA_NEW_PASSWORD=1.
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { webcrypto as crypto } from 'node:crypto';

const SOURCE = process.env.OLOA_SOURCE || 'preview/_live/_gated.html';
const OUT = process.env.OLOA_OUT || 'index.html';
const CURRENT = 'index.html';

const password = process.env.OLOA_PASSWORD;
if (!password) {
  console.error("Set OLOA_PASSWORD, e.g. OLOA_PASSWORD='…' node build.mjs");
  process.exit(1);
}
if (!existsSync(SOURCE)) {
  console.error(`Missing ${SOURCE}. Build the clean launch site first.`);
  process.exit(1);
}
const page = readFileSync(SOURCE);
if (page.includes('À valider') || page.includes('class="ribbon"')) {
  console.error(`${SOURCE} still carries team notes. Build the clean version first.`);
  process.exit(1);
}

const iterations = 250000;
const enc = new TextEncoder();
// Matches the gate's normalize(): the password is accepted in any case.
const normalized = enc.encode(password.trim().toUpperCase());
const deriveKey = async (salt, iter, usage) => {
  const base = await crypto.subtle.importKey('raw', normalized, 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: iter, hash: 'SHA-256' },
    base, { name: 'AES-GCM', length: 256 }, false, [usage]);
};

if (!process.env.OLOA_NEW_PASSWORD && existsSync(CURRENT)) {
  const m = readFileSync(CURRENT, 'utf8').match(/var PAYLOAD = "([^"]+)"/);
  if (m && m[1] !== '__PAYLOAD__') {
    const [s, i, d, n] = m[1].split('.');
    const un = (x) => Buffer.from(x, 'base64');
    try {
      await crypto.subtle.decrypt({ name: 'AES-GCM', iv: un(i) }, await deriveKey(un(s), Number(n), 'decrypt'), un(d));
    } catch {
      console.error('Stopped: this is not the password of the page that is online now. Nothing was changed.');
      process.exit(1);
    }
  }
}

const salt = crypto.getRandomValues(new Uint8Array(16));
const iv = crypto.getRandomValues(new Uint8Array(12));
const data = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await deriveKey(salt, iterations, 'encrypt'), page);

const b64 = (b) => Buffer.from(b).toString('base64');
const payload = [b64(salt), b64(iv), b64(data), iterations].join('.');
writeFileSync(OUT, readFileSync('src/gate.html', 'utf8').replace('__PAYLOAD__', () => payload));
console.log(`${OUT} written`);
