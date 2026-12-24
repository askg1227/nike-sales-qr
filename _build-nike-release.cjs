'use strict';

const assert = require('node:assert/strict');
const { createHash, randomBytes, webcrypto } = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const iterations = 600000;
const revisionPattern = /^[a-f0-9]{64}$/;

function digest(bytes) {
  return createHash('sha256').update(bytes).digest('hex');
}

function assetName(revision) {
  assert.ok(typeof revision === 'string' && revisionPattern.test(revision), 'Invalid data revision.');
  return `dashboard-${revision}.json`;
}

async function deriveKey(password, salt, usage) {
  const material = await webcrypto.subtle.importKey(
    'raw', Buffer.from(password, 'utf8'), 'PBKDF2', false, ['deriveKey'],
  );
  return webcrypto.subtle.deriveKey(
    {name:'PBKDF2', salt, iterations, hash:'SHA-256'}, material,
    {name:'AES-GCM', length:256}, false, [usage],
  );
}

async function openPayload(payload, password) {
  assert.equal(payload.schema, 1, 'Unsupported encrypted data format.');
  assert.equal(payload.iterations, iterations, 'Unsupported password derivation settings.');
  const salt = Buffer.from(payload.salt, 'base64');
  const nonce = Buffer.from(payload.nonce, 'base64');
  const ciphertext = Buffer.from(payload.ciphertext, 'base64');
  assert.ok(salt.length === 16 && nonce.length === 12 && ciphertext.length >= 17, 'Incomplete encrypted data.');
  const key = await deriveKey(password, salt, 'decrypt');
  const result = await webcrypto.subtle.decrypt({name:'AES-GCM', iv:nonce}, key, ciphertext);
  return Buffer.from(result);
}

async function encryptPayload(html, password) {
  const salt = randomBytes(16);
  const nonce = randomBytes(12);
  const key = await deriveKey(password, salt, 'encrypt');
  const result = await webcrypto.subtle.encrypt({name:'AES-GCM', iv:nonce}, key, html);
  return {
    schema:1,
    salt:salt.toString('base64'),
    nonce:nonce.toString('base64'),
    iterations,
    ciphertext:Buffer.from(result).toString('base64'),
  };
}

function dashboardData(html) {
  const text = new TextDecoder('utf-8', {fatal:true}).decode(html);
  assert.ok(/<html\b[^>]*\bdata-share-mode=["']1["']/i.test(text), 'Use the NIKE HTML exported for business partners.');
  assert.ok(/<title[^>]*>[^<]*NIKE/i.test(text), 'The export must be for NIKE.');
  const embedded = text.match(/<script\b[^>]*\bid=["']ni-data["'][^>]*>([\s\S]*?)<\/script>/i)?.[1];
  assert.ok(embedded, 'The NIKE export does not contain sales data.');
  const data = JSON.parse(embedded);
  assert.ok(data.data && Object.keys(data.data).some(month => /^\d{4}-\d{2}$/.test(month)), 'The sales report has no months.');
  return data;
}

async function checkCurrentPassword(current, revision, password, label) {
  const payload = fs.readFileSync(path.join(current, assetName(revision)));
  assert.ok(digest(payload) === revision, `Current ${label} data does not match its version entry.`);
  try {
    return await openPayload(JSON.parse(payload), password);
  } catch {
    throw new Error(`Could not open the current ${label} page. Check its password and downloaded files.`);
  }
}

async function build(htmlPath, current, output) {
  const html = fs.readFileSync(htmlPath);
  const report = dashboardData(html);
  assert.ok(!fs.existsSync(output), 'Choose a new output directory.');
  const {original, partner} = JSON.parse(fs.readFileSync(0, 'utf8'));
  assert.ok(typeof original === 'string' && original && typeof partner === 'string' && partner && original !== partner,
    'Supply the two different existing passwords on standard input.');
  const currentManifest = JSON.parse(fs.readFileSync(path.join(current, 'latest.json'), 'utf8'));
  assert.equal(currentManifest.schema, 1, 'Unsupported version information.');
  const [currentOriginal, currentPartner] = await Promise.all([
    checkCurrentPassword(current, currentManifest.revision, original, 'original'),
    checkCurrentPassword(current, currentManifest.partnerRevision, partner, 'partner'),
  ]);
  assert.ok(currentOriginal.equals(currentPartner), 'The current pages contain different dashboards.');
  const currentMonths = Object.keys(dashboardData(currentOriginal).daily || {});
  const absent = currentMonths.filter(month => !report.daily?.[month]);
  assert.ok(!absent.length, '日付指定に対応した管理用HTMLから共有版を出力してください。日別データが不足しています。');

  const [originalPayload, partnerPayload] = await Promise.all([
    encryptPayload(html, original),
    encryptPayload(html, partner),
  ]);
  const checked = await Promise.all([openPayload(originalPayload, original), openPayload(partnerPayload, partner)]);
  assert.ok(checked.every(plain => plain.equals(html)), 'Release verification failed.');

  const originalJson = JSON.stringify(originalPayload) + '\n';
  const partnerJson = JSON.stringify(partnerPayload) + '\n';
  const revision = digest(originalJson);
  const partnerRevision = digest(partnerJson);
  fs.mkdirSync(output);
  fs.writeFileSync(path.join(output, assetName(revision)), originalJson);
  fs.writeFileSync(path.join(output, assetName(partnerRevision)), partnerJson);
  fs.writeFileSync(path.join(output, 'latest.json'), JSON.stringify({schema:1, revision, partnerRevision}) + '\n');
  console.log('Verified both NIKE pages. Upload all three generated files to the repository root in one commit.');
}

function usage() {
  console.log('Usage: node _build-nike-release.cjs <shared-export.html> <current-public-files-dir> <new-output-dir>');
  console.log('Current files: root latest.json and its two dashboard-<revision>.json files from the NIKE site.');
  console.log('Standard input: a private JSON object with the keys original and partner for the existing passwords.');
}

if (require.main === module) {
  const args = process.argv.slice(2);
  if (args.includes('--help') || args.length !== 3) {
    usage();
    process.exitCode = args.includes('--help') ? 0 : 1;
  } else {
    build(...args).catch(error => {
      console.error(error.message);
      process.exitCode = 1;
    });
  }
}
