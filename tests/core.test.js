'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const core = require('../src/core.js');

test('escapeHtml neutralizes XSS vectors', () => {
  const payload = `<img src=x onerror="alert('xss')"> & test`;
  const escaped = core.escapeHtml(payload);
  assert.equal(escaped.includes('<'), false);
  assert.equal(escaped.includes('>'), false);
  assert.equal(escaped.includes('"'), false);
  assert.equal(escaped.includes("'"), false);
  assert.match(escaped, /&lt;img/);
  assert.match(escaped, /&amp; test/);
});

test('sha256Fallback matches Node crypto SHA-256', () => {
  const input = 'aura-demo-salt-v3-main:1234';
  const expected = crypto.createHash('sha256').update(input, 'utf8').digest('hex');
  assert.equal(core.sha256Fallback(input), expected);
});

test('hashPin hashes PIN with salt consistently', async () => {
  const h1 = await core.hashPin('1234', 'saltA');
  const h2 = await core.hashPin('1234', 'saltA');
  const h3 = await core.hashPin('1234', 'saltB');
  assert.equal(h1.length, 64);
  assert.equal(core.safeEqual(h1, h2), true);
  assert.equal(core.safeEqual(h1, h3), false);
});

test('validateOrgInput accepts valid data and rejects bad INN/PIN', () => {
  const valid = core.validateOrgInput({
    name: 'AURA Bistro',
    legalName: 'ООО «Аура»',
    inn: '7704123456',
    city: 'Москва',
    taxRate: 6,
    pin: '1234'
  });
  assert.equal(valid.ok, true);

  const badInn = core.validateOrgInput({
    name: 'AURA',
    legalName: 'ООО «Аура»',
    inn: '12345',
    city: 'Москва',
    taxRate: 6,
    pin: '1234'
  });
  assert.equal(badInn.ok, false);

  const badPin = core.validateOrgInput({
    name: 'AURA',
    legalName: 'ООО «Аура»',
    inn: '7704123456',
    city: 'Москва',
    taxRate: 6,
    pin: 'abcd'
  });
  assert.equal(badPin.ok, false);
});

test('brute-force guard locks after MAX_LOGIN_ATTEMPTS', () => {
  let state = core.resetLoginGuard();
  const t0 = 1_000_000;
  for (let i = 0; i < core.MAX_LOGIN_ATTEMPTS - 1; i++) {
    state = core.recordFailedLogin(state, t0);
    assert.equal(core.getLockoutRemainingMs(state, t0), 0);
  }
  state = core.recordFailedLogin(state, t0);
  assert.equal(core.getLockoutRemainingMs(state, t0), core.LOCKOUT_MS);
  assert.equal(core.getLockoutRemainingMs(state, t0 + core.LOCKOUT_MS + 1), 0);
});

test('getNextOrderId is monotonic and avoids collisions', () => {
  assert.equal(core.getNextOrderId([]), 101);
  assert.equal(core.getNextOrderId([{ id: 101 }, { id: 105 }, { id: 102 }]), 106);
});

test('calculateFinanceReport computes P&L for month, week, and today', () => {
  const activeOrg = { baseMonthlyRevenue: 2000000, taxRate: 6 };
  const expenses = [
    { category: 'Аренда', amount: 300000 },
    { category: 'ФОТ', amount: 400000 }
  ];
  const orders = [{ status: 'Оплачен' }, { status: 'Готовится' }];

  const month = core.calculateFinanceReport({ activeOrg, shiftRevenue: 100000, expenses, orders, period: 'month' });
  assert.equal(month.revenueTotal, 2100000);
  assert.equal(month.totalExpenses, 700000);
  assert.equal(month.tax, 126000);
  assert.equal(month.ebitda, 1400000);
  assert.equal(month.netProfit, 1274000);
  assert.equal(month.closedOrdersCount, 980);

  const today = core.calculateFinanceReport({ activeOrg, shiftRevenue: 10000, expenses, orders, period: 'today' });
  assert.equal(today.revenueTotal, 10000);
  assert.equal(today.closedOrdersCount, 1);
});

test('calculateFinanceReport supports 15% and 20% tax rates', () => {
  const r15 = core.calculateFinanceReport({ activeOrg: { baseMonthlyRevenue: 1000000, taxRate: 15 }, period: 'month' });
  const r20 = core.calculateFinanceReport({ activeOrg: { baseMonthlyRevenue: 1000000, taxRate: 20 }, period: 'month' });
  assert.equal(r15.tax, 150000);
  assert.equal(r20.tax, 200000);
});

test('createMemoCache tracks hits, misses, and evicts oldest entry (LRU)', () => {
  const cache = core.createMemoCache(2);
  assert.equal(cache.get('a'), undefined);
  cache.set('a', 1);
  cache.set('b', 2);
  assert.equal(cache.get('a'), 1); // 'a' becomes MRU
  cache.set('c', 3); // evicts 'b'
  assert.equal(cache.get('b'), undefined);
  assert.equal(cache.get('c'), 3);
  const stats = cache.stats();
  assert.equal(stats.hits, 2);
  assert.equal(stats.misses, 2);
  assert.equal(stats.size, 2);
});

test('isLowStock detects threshold accurately', () => {
  assert.equal(core.isLowStock({ amount: 3, minAlert: 4 }), true);
  assert.equal(core.isLowStock({ amount: 4, minAlert: 4 }), true);
  assert.equal(core.isLowStock({ amount: 5, minAlert: 4 }), false);
});

test('validateBackupPayload rejects malformed JSON and strips __proto__', () => {
  const bad = core.validateBackupPayload({ elements: [] });
  assert.equal(bad.ok, false);

  const polluted = JSON.parse('{"elements":[],"menuItems":[],"inventory":[],"bookings":[],"expenses":[],"orders":[],"shiftRevenue":500,"__proto__":{"polluted":true}}');
  const res = core.validateBackupPayload(polluted);
  assert.equal(res.ok, true);
  assert.equal(({}).polluted, undefined);
  assert.equal(res.data.shiftRevenue, 500);
});

test('normalizeTheme defaults unknown values to dark', () => {
  assert.equal(core.normalizeTheme('light'), 'light');
  assert.equal(core.normalizeTheme('dark'), 'dark');
  assert.equal(core.normalizeTheme('neon'), 'dark');
});
