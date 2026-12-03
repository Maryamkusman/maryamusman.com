#!/usr/bin/env node
// Encrypts the passcode-protected parts of index.html.
//
//   node tools/lock.mjs lock     private/<file>  ->  encrypted blob in index.html
//   node tools/lock.mjs unlock   encrypted blob in index.html  ->  private/<file>
//
// Each <script class="lock-data" data-for="<file>"> in index.html holds one private file:
//   play.html   the Connect 4 game embed
//   links.json  real URLs for project links marked data-link="<name>"
//
// The passcode comes from the LOCK_PASSCODE env var, or is asked for.
// private/ is gitignored: never commit it (the repo is public).
// Format must match the decrypt code in index.html: base64(salt16 | iv12 | AES-256-GCM ciphertext),
// key = PBKDF2-SHA256(passcode, salt, ITERATIONS).

import { readFileSync, writeFileSync, mkdirSync, existsSync } from 'node:fs';
import { webcrypto as crypto } from 'node:crypto';
import { createInterface } from 'node:readline/promises';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ITERATIONS = 600000;
const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const indexPath = join(root, 'index.html');
const privDir = join(root, 'private');
const BLOB_RE = /(<script type="text\/plain" class="lock-data" data-for="([\w.-]+)">)([^<]*)(<\/script>)/g;

async function key(pass, salt) {
  const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(pass), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: ITERATIONS, hash: 'SHA-256' },
    base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

async function encrypt(pass, text) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await key(pass, salt), new TextEncoder().encode(text)));
  return Buffer.concat([salt, iv, ct]).toString('base64');
}

async function decrypt(pass, b64) {
  const buf = Buffer.from(b64, 'base64');
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: buf.subarray(16, 28) }, await key(pass, buf.subarray(0, 16)), buf.subarray(28));
  return new TextDecoder().decode(pt);
}

async function passcode() {
  if (process.env.LOCK_PASSCODE) return process.env.LOCK_PASSCODE;
  const rl = createInterface({ input: process.stdin, output: process.stdout });
  const p = await rl.question('Passcode: ');
  rl.close();
  return p.trim();
}

const cmd = process.argv[2];
if (cmd !== 'lock' && cmd !== 'unlock') {
  console.error('usage: node tools/lock.mjs lock|unlock');
  process.exit(1);
}
const pass = await passcode();
if (!pass) { console.error('No passcode given.'); process.exit(1); }
let html = readFileSync(indexPath, 'utf8');
const blobs = [...html.matchAll(BLOB_RE)];
if (!blobs.length) { console.error('No lock-data blocks found in index.html.'); process.exit(1); }

if (cmd === 'lock') {
  for (const m of blobs) {
    const src = join(privDir, m[2]);
    if (!existsSync(src)) { console.error(`Missing ${src} (run unlock first?)`); process.exit(1); }
    const blob = await encrypt(pass, readFileSync(src, 'utf8'));
    html = html.replace(m[0], m[1] + blob + m[4]);
    console.log(`locked ${m[2]}`);
  }
  writeFileSync(indexPath, html);
} else {
  mkdirSync(privDir, { recursive: true });
  for (const m of blobs) {
    try {
      writeFileSync(join(privDir, m[2]), await decrypt(pass, m[3]));
      console.log(`unlocked private/${m[2]}`);
    } catch {
      console.error(`Wrong passcode for ${m[2]}.`); process.exit(1);
    }
  }
}
