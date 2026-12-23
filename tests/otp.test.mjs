import assert from 'node:assert/strict';
import test from 'node:test';
import { generate, readExport, readLink, readRecovery } from '../static/scripts/otp.js';

const secret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';

test('matches the RFC 6238 and RFC 4226 vectors', async () => {
  assert.equal(await generate({ secret, digits: 8 }, 59_000), '94287082');
  assert.equal(await generate({ secret, digits: 8 }, 20000000000_000), '65353130');
  assert.equal(await generate({ secret: 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA', digits: 8, algorithm: 'SHA-256' }, 59_000), '46119246');
  assert.deepEqual(await Promise.all([0, 1, 9].map((counter) => generate({ secret, kind: 'counter', counter }))), ['755224', '287082', '520489']);
});

test('Steam codes are five of its own letters', async () => {
  assert.match(await generate({ secret, kind: 'steam' }, 59_000), /^[23456789BCDFGHJKMNPQRTVWXY]{5}$/);
});

test('reads otpauth links', () => {
  assert.deepEqual(readLink('otpauth://totp/GitHub:mist%20x?secret=jbswy3dpehpk3pxp&issuer=GitHub&digits=8&period=60&algorithm=SHA256').codes,
    [{ issuer: 'GitHub', name: 'mist x', secret: 'JBSWY3DPEHPK3PXP', digits: 8, algorithm: 'SHA-256', period: 60 }]);
  const [counter] = readLink('otpauth://hotp/Bank?secret=JBSWY3DPEHPK3PXP&counter=4').codes;
  assert.equal(counter.kind, 'counter');
  assert.equal(counter.counter, 4);
  assert.equal(counter.issuer, 'Bank');
  assert.equal(readLink('steam://JBSWY3DPEHPK3PXP').codes[0].kind, 'steam');
  assert.equal(readLink('otpauth://totp/x?secret=not!base32'), null);
  assert.equal(readLink('https://example.com'), null);
});

test('reads a Google Authenticator export', () => {
  assert.equal(readLink('otpauth-migration://offline?data=CjEK'), null);
  const str = (field, bytes) => [field << 3 | 2, bytes.length, ...bytes];
  const item = [...str(1, [...'Hello!\xde\xad\xbe\xef'].map((c) => c.charCodeAt(0))), ...str(2, Buffer.from('Example:alice@google.com')), ...str(3, Buffer.from('Example')), 4 << 3, 1, 5 << 3, 1, 6 << 3, 2];
  const md5 = [...str(1, [1, 2, 3, 4, 5, 6]), ...str(2, Buffer.from('old')), 4 << 3, 4];
  const data = Buffer.from([...str(1, item), ...str(1, item), ...str(1, md5), 2 << 3, 1, 3 << 3, 3, 4 << 3, 1]).toString('base64');
  const { codes: read, skipped, part } = readLink(`otpauth-migration://offline?data=${encodeURIComponent(data)}`);
  assert.equal(skipped, 1);
  assert.deepEqual(part, { of: 3, at: 2, batch: 0 });
  assert.equal(read.length, 2);
  assert.deepEqual(read[0], { issuer: 'Example', name: 'alice@google.com', secret: 'JBSWY3DPEHPK3PXP', digits: 6, algorithm: 'SHA-1', period: 30 });
});

test('reads a sign-in code only from rotur.dev', () => {
  assert.deepEqual(readLink('https://rotur.dev/link?code=a1b2c3'), { signIn: 'A1B2C3' });
  assert.deepEqual(readLink('https://rotur.dev/auth?link_code=A1B2C3'), { signIn: 'A1B2C3' });
  assert.equal(readLink('https://rotur.dev.example.com/link?code=A1B2C3'), null);
  assert.equal(readLink('https://rotur.dev/link?code=A1'), null);
});

test('reads other apps\' files and says what it skipped', () => {
  const aegis = { db: { entries: [{ type: 'totp', name: 'a', issuer: 'X', info: { secret, algo: 'SHA1', digits: 6, period: 30 } }, { type: 'motp', name: 'b', info: { secret } }] } };
  assert.equal(readExport(JSON.stringify(aegis)).codes[0].issuer, 'X');
  assert.equal(readExport(JSON.stringify(aegis)).skipped, 1);
  assert.equal(readExport(JSON.stringify({ services: [{ name: 'Y', secret, otp: { account: 'me', tokenType: 'TOTP' } }] })).codes[0].name, 'me');
  const own = { version: 1, entries: [{ id: 'old', issuer: 'Z', name: '', secret, recovery: [{ code: 'aa', used: true }] }] };
  assert.deepEqual(readExport(JSON.stringify(own)).codes[0].recovery, [{ code: 'aa', used: true }]);
  assert.equal(readExport(`otpauth://totp/a?secret=${secret}\n`).codes.length, 1);
  assert.equal(readExport('hello'), null);
  assert.equal(readExport('{"db":"encrypted"}'), null);
});

test('reads backup codes however a site lays them out', () => {
  assert.deepEqual(readRecovery('1. abcde-12345\n2) fghij-67890\n\n1234 5678    8765 4321\n1234 5678'), ['abcde-12345', 'fghij-67890', '1234 5678', '8765 4321']);
});

test('keeps every backup code, however long or many', () => {
  const phrase = Array.from({ length: 24 }, (_, i) => `word${i}`).join(' ');
  assert.deepEqual(readRecovery(phrase), [phrase]);
  assert.equal(readRecovery(Array.from({ length: 100 }, (_, i) => `code-${i}`).join('\n')).length, 100);
});
