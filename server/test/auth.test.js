'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { hashPassword, verifyPassword, Sessions, RateLimiter, parseCookies } = require('../src/auth');

test('password hashing verifies only the right password', () => {
  const h = hashPassword('correct horse battery');
  assert.ok(verifyPassword('correct horse battery', h));
  assert.ok(!verifyPassword('wrong', h));
  assert.ok(!verifyPassword('x', 'garbage'));
  assert.ok(!h.includes('$'));
});

test('sessions: valid, tampered, expired, revoked', () => {
  const s = new Sessions('s'.repeat(32));
  const t = s.create('me');
  assert.equal(s.verify(t).user, 'me');
  assert.equal(s.verify(t.slice(0, -2) + 'xx'), null);
  assert.equal(new Sessions('o'.repeat(32)).verify(t), null); // different secret
  s.revoke(t);
  assert.equal(s.verify(t), null);
  const short = new Sessions('s'.repeat(32), -1);
  assert.equal(short.verify(short.create('me')), null);
});

test('rate limiter counts recorded failures only', () => {
  const r = new RateLimiter(2, 1000);
  assert.ok(r.allowed('a')); r.record('a'); assert.ok(r.allowed('a')); r.record('a');
  assert.ok(!r.allowed('a'));
  assert.ok(r.allowed('b'));
});

test('cookie parsing', () => {
  assert.deepEqual(parseCookies('a=1; b=two%20words'), { a: '1', b: 'two words' });
});
