// Run the compiled SDK against a local server. No npm packages or account required.
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { once } from 'node:events';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test, after } from 'node:test';
import { promisify } from 'node:util';

const run = promisify(execFile);
const license = { ProductId: 1234, Key: 'ABCD-EFGH', F1: true };
const directory = await mkdtemp(join(tmpdir(), 'cryptolens-c-'));
let reply;
let lastRequest;
const server = createServer(async (req, res) => {
  let body = '';
  for await (const chunk of req) body += chunk;
  lastRequest = { path: req.url, method: req.method, form: Object.fromEntries(new URLSearchParams(body)) };
  res.writeHead(200, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(reply));
});
server.listen(0, '127.0.0.1');
await once(server, 'listening');
const url = 'http://127.0.0.1:' + server.address().port + '/licenses/';

after(async () => {
  server.close();
  await rm(directory, { recursive: true, force: true });
});

async function sdk(operation, publicKey, key = 'abcd-EfGh', endpoint = url) {
  lastRequest = undefined;
  const { stdout } = await run(process.argv[2], [operation, key, publicKey, endpoint],
    { timeout: 8000, windowsHide: true });
  return stdout.trim();
}

function fixture(algorithm) {
  const rsa = algorithm === 'rsa';
  const { publicKey, privateKey } = rsa
    ? generateKeyPairSync('rsa', { modulusLength: 2048 })
    : generateKeyPairSync('ml-dsa-44');
  const der = publicKey.export({ type: 'spki', format: 'der' });
  const pem = publicKey.export({ type: 'spki', format: 'pem' });
  const keyId = createHash('sha256').update(der).digest('hex');
  let dashboardKey = der.toString('base64');
  if (rsa) {
    const { n, e } = publicKey.export({ format: 'jwk' });
    const base64 = value => Buffer.from(value, 'base64url').toString('base64');
    dashboardKey = '<RSAKeyValue><Modulus>' + base64(n) + '</Modulus><Exponent>' +
      base64(e) + '</Exponent></RSAKeyValue>';
  }

  function response(claims = license, fields = {}) {
    const payload = rsa ? claims : { format: 'MLDsaV1', algorithm: 'ML-DSA-44', keyId, license: claims, ...fields };
    const data = Buffer.from(JSON.stringify(payload));
    return {
      result: 0,
      [rsa ? 'licenseKey' : 'signedPayload']: data.toString('base64'),
      signature: sign(rsa ? 'sha256' : null, data, privateKey).toString('base64')
    };
  }
  return { dashboardKey, pem, response };
}

const rsa = fixture('rsa');
const ml = fixture('ml-dsa-44');
for (const [name, keys] of [['RSA', rsa], ['ML-DSA-44', ml]]) {
  for (const method of ['Activate', 'GetKey']) {
    test(name + ' ' + method + ' accepts mixed case and uses the configured server', async () => {
      reply = keys.response();
      const publicKey = method === 'Activate' ? keys.dashboardKey : keys.pem;
      assert.deepEqual(JSON.parse(await sdk(method, publicKey)), license);
      const form = { token: 'test+token/=&', ProductId: '1234', Key: 'abcd-EfGh' };
      if (keys === rsa) Object.assign(form, { Sign: 'true', SignMethod: '1', ModelVersion: '3' });
      else form.LicenseFormat = 'MLDsaV1';
      if (method === 'Activate') Object.assign(form, { MachineCode: 'pc & +/', FloatingTimeInterval: '60' });
      assert.deepEqual(lastRequest, { path: '/licenses/api/key/' + method, method: 'POST', form });
    });
  }

  test(name + ' uses the configured machine code only for NULL', async () => {
    reply = keys.response();
    assert.deepEqual(JSON.parse(await sdk('ActivateDefault', keys.dashboardKey)), license);
    assert.equal(lastRequest.form.MachineCode, 'configured +/&');
    assert.equal(lastRequest.form.FloatingTimeInterval, '60');
    assert.deepEqual(JSON.parse(await sdk('ActivateEmpty', keys.dashboardKey)), license);
    assert.equal(lastRequest.form.MachineCode, '');
    assert.equal(lastRequest.form.FloatingTimeInterval, undefined);
  });

  test(name + ' rejects wrong products, different keys and damaged signatures', async () => {
    reply = keys.response({ ...license, ProductId: 4321 });
    assert.equal(await sdk('GetKey', keys.dashboardKey), 'error 13');
    reply = keys.response();
    for (const wrong of ['abcd-efgi', 'abcd-efg', 'abcd-efgh!', 'abcd efgh']) {
      assert.equal(await sdk('Activate', keys.dashboardKey, wrong), 'error 13');
    }
    const signature = Buffer.from(reply.signature, 'base64');
    signature[0] ^= 1;
    reply.signature = signature.toString('base64');
    assert.equal(await sdk('GetKey', keys.dashboardKey), 'error 13');
  });

  test(name + ' keeps server error codes', async () => {
    for (const [message, reason] of [
      ['Unable to authenticate.', 23],
      ['The key is blocked and cannot be accessed.', 28],
      ['Cannot activate the new device as the limit has been reached.', 29],
      ['Unrecognized server error', 22]
    ]) {
      reply = { result: 1, message };
      assert.equal(await sdk('Activate', keys.dashboardKey), 'error ' + reason);
    }
  });
}

test('RSA reports a missing license key for restricted Activate and GetKey responses', async () => {
  for (const method of ['Activate', 'GetKey']) {
    for (const Key of [null, undefined]) {
      reply = rsa.response({ ...license, Key });
      assert.equal(await sdk(method, rsa.dashboardKey), 'error 30');
    }
  }
});

test('ML-DSA reports restricted tokens for Activate and GetKey', async () => {
  for (const method of ['Activate', 'GetKey']) {
    reply = { result: 1, message: 'MLDsaV1 requires permission to return the license key.' };
    assert.equal(await sdk(method, ml.dashboardKey), 'error 30');
  }
});

test('missing keys do not mask invalid signatures, products or malformed claims', async () => {
  reply = rsa.response({ ...license, Key: null });
  const signature = Buffer.from(reply.signature, 'base64');
  signature[0] ^= 1;
  reply.signature = signature.toString('base64');
  assert.equal(await sdk('GetKey', rsa.dashboardKey), 'error 13');

  reply = rsa.response({ ...license, ProductId: 4321, Key: null });
  assert.equal(await sdk('GetKey', rsa.dashboardKey), 'error 13');
  reply = rsa.response({ ...license, Key: 123 });
  assert.equal(await sdk('GetKey', rsa.dashboardKey), 'error 13');
  reply = ml.response({ ...license, Key: null });
  assert.equal(await sdk('GetKey', ml.dashboardKey), 'error 13');
});

test('ML-DSA checks the signed format, algorithm and key ID exactly', async () => {
  for (const fields of [{ format: 'mldsaV1' }, { algorithm: 'ml-dsa-44' }, { keyId: 'wrong' }]) {
    reply = ml.response(license, fields);
    assert.equal(await sdk('GetKey', ml.dashboardKey), 'error 13');
  }
});

test('ML-DSA file verification checks license identity and accepts mixed case', async () => {
  const path = join(directory, 'license.skm');
  await writeFile(path, JSON.stringify(ml.response()));
  assert.deepEqual(JSON.parse(await sdk('File', ml.dashboardKey, 'abcd-efgh', path)), license);
  assert.equal(await sdk('File', ml.pem, 'abcd-efgi', path), 'invalid file');
});

test('ML-DSA preserves License Server errors with Result and Message', async () => {
  reply = { Result: 1, Message: 'Cannot activate the new device as the limit has been reached.' };
  assert.equal(await sdk('Activate', ml.dashboardKey), 'error 29');

  reply = { Result: 1, Message: 'Could not find the key.' };
  assert.equal(await sdk('GetKey', ml.dashboardKey), 'error 27');
});

test('ML-DSA still requires a lowercase result for success', async () => {
  const { signedPayload, signature } = ml.response();
  reply = { Result: 0, Message: 'Could not find the key.', signedPayload, signature };
  assert.equal(await sdk('GetKey', ml.dashboardKey), 'error 22');
});

test('legacy License Server RSA envelopes are still supported', async () => {
  const { licenseKey, signature } = rsa.response();
  reply = { Result: 0, LicenseKey: licenseKey, Signature: signature };
  const formattedXml = rsa.dashboardKey.replace('><Exponent>', '>\n  <Exponent>');
  assert.deepEqual(JSON.parse(await sdk('GetKey', formattedXml)), license);
  reply = { Result: 1, Message: 'Could not find the key.' };
  assert.equal(await sdk('GetKey', formattedXml), 'error 27');
});

test('rejects malformed XML and explicit algorithm mismatches locally', async () => {
  for (const invalid of [rsa.dashboardKey + 'extra', rsa.dashboardKey.replace('Modulus', 'Unknown'),
    rsa.dashboardKey.replace(/<Exponent>.*<\/Exponent>/, '<Exponent>!</Exponent>')]) {
    assert.equal(await sdk('Activate', invalid), 'error 25');
    assert.equal(lastRequest, undefined);
  }
  assert.equal(await sdk('RsaOnly', ml.dashboardKey), 'error 25');
  assert.equal(lastRequest, undefined);
  assert.equal(await sdk('MlDsaOnly', rsa.dashboardKey), 'error 25');
  assert.equal(lastRequest, undefined);
});

test('hosted helpers reject invalid keys before sending a request', async () => {
  assert.equal(await sdk('InvalidActivate', '<RSAKeyValue></RSAKeyValue>'), 'error 25');
  assert.equal(await sdk('InvalidGet', 'bad-format'), 'error 25');
});
