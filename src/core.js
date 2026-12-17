(function (root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) {
    module.exports = api;
  }
  if (root) {
    root.AuraCore = api;
  }
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  const EXPENSE_CATEGORIES = ['ФОТ', 'Сырье', 'Аренда', 'Коммуналка', 'Маркетинг'];
  const TABLE_STATUSES = ['free', 'busy', 'reserved'];
  const NEXT_TABLE_STATUS = {
    free: 'busy',
    busy: 'reserved',
    reserved: 'free'
  };
  const VALID_THEMES = ['dark', 'light'];
  const MAX_LOGIN_ATTEMPTS = 5;
  const LOCKOUT_MS = 30 * 1000;

  /**
   * Escapes text for safe insertion into HTML templates (XSS mitigation).
   */
  function escapeHtml(value) {
    return String(value ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  /**
   * Pure JS SHA-256 (FIPS 180-4) fallback for non-secure contexts (plain HTTP / file://).
   */
  function sha256Fallback(message) {
    function rightRotate(value, amount) {
      return (value >>> amount) | (value << (32 - amount));
    }

    const utf8 = unescape(encodeURIComponent(String(message)));
    const words = [];
    for (let i = 0; i < utf8.length; i++) {
      words[i >> 2] |= (utf8.charCodeAt(i) & 0xff) << (24 - (i % 4) * 8);
    }
    const bitLen = utf8.length * 8;
    words[bitLen >> 5] |= 0x80 << (24 - (bitLen % 32));
    words[((bitLen + 64 >> 9) << 4) + 15] = bitLen;

    const H = [
      0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
      0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    ];
    const K = [
      0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
      0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
      0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
      0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
      0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
      0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
      0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
      0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
    ];

    const w = new Array(64);
    for (let i = 0; i < words.length; i += 16) {
      for (let t = 0; t < 16; t++) w[t] = words[i + t] | 0;
      for (let t = 16; t < 64; t++) {
        const s0 = rightRotate(w[t - 15], 7) ^ rightRotate(w[t - 15], 18) ^ (w[t - 15] >>> 3);
        const s1 = rightRotate(w[t - 2], 17) ^ rightRotate(w[t - 2], 19) ^ (w[t - 2] >>> 10);
        w[t] = (w[t - 16] + s0 + w[t - 7] + s1) | 0;
      }

      let a = H[0], b = H[1], c = H[2], d = H[3];
      let e = H[4], f = H[5], g = H[6], h = H[7];

      for (let t = 0; t < 64; t++) {
        const S1 = rightRotate(e, 6) ^ rightRotate(e, 11) ^ rightRotate(e, 25);
        const ch = (e & f) ^ (~e & g);
        const temp1 = (h + S1 + ch + K[t] + w[t]) | 0;
        const S0 = rightRotate(a, 2) ^ rightRotate(a, 13) ^ rightRotate(a, 22);
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const temp2 = (S0 + maj) | 0;

        h = g; g = f; f = e; e = (d + temp1) | 0;
        d = c; c = b; b = a; a = (temp1 + temp2) | 0;
      }

      H[0] = (H[0] + a) | 0; H[1] = (H[1] + b) | 0;
      H[2] = (H[2] + c) | 0; H[3] = (H[3] + d) | 0;
      H[4] = (H[4] + e) | 0; H[5] = (H[5] + f) | 0;
      H[6] = (H[6] + g) | 0; H[7] = (H[7] + h) | 0;
    }

    return H.map(v => (v >>> 0).toString(16).padStart(8, '0')).join('');
  }

  function generateSalt(lengthBytes = 16) {
    const g = typeof globalThis !== 'undefined' ? globalThis : {};
    if (g.crypto && typeof g.crypto.getRandomValues === 'function') {
      const bytes = new Uint8Array(lengthBytes);
      g.crypto.getRandomValues(bytes);
      return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
    }
    let fallback = '';
    for (let i = 0; i < lengthBytes; i++) {
      fallback += Math.floor(Math.random() * 256).toString(16).padStart(2, '0');
    }
    return fallback;
  }

  async function hashPin(pin, salt) {
    const input = `${salt}:${String(pin)}`;
    const g = typeof globalThis !== 'undefined' ? globalThis : {};
    if (g.crypto && g.crypto.subtle && typeof TextEncoder !== 'undefined') {
      const encoded = new TextEncoder().encode(input);
      const buf = await g.crypto.subtle.digest('SHA-256', encoded);
      return Array.from(new Uint8Array(buf), b => b.toString(16).padStart(2, '0')).join('');
    }
    return sha256Fallback(input);
  }

  function safeEqual(a, b) {
    const strA = String(a ?? '');
    const strB = String(b ?? '');
    if (strA.length !== strB.length) return false;
    let diff = 0;
    for (let i = 0; i < strA.length; i++) {
      diff |= strA.charCodeAt(i) ^ strB.charCodeAt(i);
    }
    return diff === 0;
  }

  function validateOrgInput(input) {
    const errors = [];
    const name = String(input.name ?? '').trim();
    const legalName = String(input.legalName ?? '').trim();
    const inn = String(input.inn ?? '').trim();
    const city = String(input.city ?? '').trim();
    const taxRate = Number(input.taxRate);
    const pin = String(input.pin ?? '').trim();

    if (name.length < 2 || name.length > 60) {
      errors.push('Название ресторана должно быть от 2 до 60 символов.');
    }
    if (legalName.length < 3 || legalName.length > 80) {
      errors.push('Укажите корректное юридическое лицо (от 3 до 80 символов).');
    }
    if (!/^\d{10}(\d{2})?$/.test(inn)) {
      errors.push('ИНН должен содержать ровно 10 (юр. лицо) или 12 (ИП) цифр.');
    }
    if (city.length < 2 || city.length > 80) {
      errors.push('Укажите город / локацию (от 2 до 80 символов).');
    }
    if (![6, 15, 20].includes(taxRate)) {
      errors.push('Некорректная налоговая ставка.');
    }
    if (!/^\d{4,6}$/.test(pin)) {
      errors.push('ПИН-код должен состоять из 4–6 цифр.');
    }

    return {
      ok: errors.length === 0,
      errors,
      value: { name, legalName, inn, city, taxRate, pin }
    };
  }

  function getLockoutRemainingMs(state, now = Date.now()) {
    const lockedUntil = Number(state?.lockedUntil || 0);
    return lockedUntil > now ? lockedUntil - now : 0;
  }

  function recordFailedLogin(state, now = Date.now()) {
    const prev = state && typeof state === 'object' ? state : { attempts: 0, lockedUntil: 0 };
    if (getLockoutRemainingMs(prev, now) > 0) {
      return { attempts: prev.attempts, lockedUntil: prev.lockedUntil };
    }
    const attempts = Number(prev.attempts || 0) + 1;
    if (attempts >= MAX_LOGIN_ATTEMPTS) {
      return { attempts: 0, lockedUntil: now + LOCKOUT_MS };
    }
    return { attempts, lockedUntil: 0 };
  }

  function resetLoginGuard() {
    return { attempts: 0, lockedUntil: 0 };
  }

  function getNextOrderId(orders) {
    if (!Array.isArray(orders) || orders.length === 0) return 101;
    const maxId = orders.reduce((max, o) => {
      const id = Number(o && o.id);
      return Number.isFinite(id) && id > max ? id : max;
    }, 100);
    return maxId + 1;
  }

  function calculateFinanceReport({ activeOrg, shiftRevenue = 0, expenses = [], orders = [], period = 'month' }) {
    const baseRevenue = Number(activeOrg?.baseMonthlyRevenue ?? 1800000);
    const safeShift = Number.isFinite(Number(shiftRevenue)) ? Number(shiftRevenue) : 0;
    const taxRate = Number(activeOrg?.taxRate ?? 6);

    let revenueTotal = baseRevenue + safeShift;
    let multiplier = 1;
    let closedOrdersCount = 980;

    if (period === 'today') {
      revenueTotal = safeShift;
      multiplier = 0.033;
      closedOrdersCount = orders.filter(o => o && o.status === 'Оплачен').length;
    } else if (period === 'week') {
      revenueTotal = Math.round((baseRevenue / 4) + safeShift);
      multiplier = 0.25;
      closedOrdersCount = 245;
    }

    const categorySums = {};
    EXPENSE_CATEGORIES.forEach(cat => { categorySums[cat] = 0; });

    let totalExpenses = 0;
    expenses.forEach(item => {
      if (!item) return;
      const amt = Number(item.amount);
      if (!Number.isFinite(amt) || amt < 0) return;
      const periodAmount = Math.round(amt * multiplier);
      totalExpenses += periodAmount;
      if (Object.prototype.hasOwnProperty.call(categorySums, item.category)) {
        categorySums[item.category] += periodAmount;
      }
    });

    const tax = Math.round(revenueTotal * (taxRate / 100));
    const ebitda = revenueTotal - totalExpenses;
    const netProfit = ebitda - tax;
    const margin = revenueTotal > 0 ? ((netProfit / revenueTotal) * 100).toFixed(1) : '0.0';

    const categoryBreakdown = EXPENSE_CATEGORIES.map(category => {
      const sum = categorySums[category];
      const pct = totalExpenses > 0 ? Math.round((sum / totalExpenses) * 100) : 0;
      return { category, sum, pct };
    });

    return {
      revenueTotal,
      totalExpenses,
      tax,
      ebitda,
      netProfit,
      margin,
      closedOrdersCount,
      categoryBreakdown
    };
  }

  /**
   * Bounded in-memory LRU/TTL cache for P&L calculations (Caching topic).
   */
  function createMemoCache(maxEntries = 32) {
    const store = new Map();
    let hits = 0;
    let misses = 0;

    return {
      get(key) {
        if (!store.has(key)) {
          misses += 1;
          return undefined;
        }
        hits += 1;
        const val = store.get(key);
        // Refresh recency (LRU)
        store.delete(key);
        store.set(key, val);
        return val;
      },
      set(key, value) {
        if (store.has(key)) store.delete(key);
        store.set(key, value);
        if (store.size > maxEntries) {
          const oldestKey = store.keys().next().value;
          store.delete(oldestKey);
        }
      },
      clear() {
        store.clear();
      },
      stats() {
        return { size: store.size, hits, misses, maxEntries };
      }
    };
  }

  function isLowStock(item) {
    if (!item) return false;
    return Number(item.amount) <= Number(item.minAlert);
  }

  function sanitizeParsedJson(value) {
    if (Array.isArray(value)) {
      return value.map(sanitizeParsedJson);
    }
    if (value && typeof value === 'object') {
      const clean = {};
      for (const key of Object.keys(value)) {
        if (key === '__proto__' || key === 'constructor' || key === 'prototype') continue;
        clean[key] = sanitizeParsedJson(value[key]);
      }
      return clean;
    }
    return value;
  }

  function validateBackupPayload(raw) {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
      return { ok: false, error: 'Файл бэкапа должен быть JSON-объектом.' };
    }
    const data = sanitizeParsedJson(raw);
    const requiredArrays = ['elements', 'menuItems', 'inventory', 'bookings', 'expenses', 'orders'];
    for (const key of requiredArrays) {
      if (!Array.isArray(data[key])) {
        return { ok: false, error: `Отсутствует или повреждён раздел "${key}".` };
      }
    }
    const shiftRevenue = Number(data.shiftRevenue ?? 0);
    if (!Number.isFinite(shiftRevenue) || shiftRevenue < 0) {
      return { ok: false, error: 'Некорректное значение shiftRevenue.' };
    }

    return {
      ok: true,
      data: {
        elements: data.elements,
        menuItems: data.menuItems,
        inventory: data.inventory,
        bookings: data.bookings,
        expenses: data.expenses,
        orders: data.orders,
        shiftRevenue
      }
    };
  }

  function normalizeTheme(theme) {
    return VALID_THEMES.includes(theme) ? theme : 'dark';
  }

  return {
    EXPENSE_CATEGORIES,
    TABLE_STATUSES,
    NEXT_TABLE_STATUS,
    MAX_LOGIN_ATTEMPTS,
    LOCKOUT_MS,
    escapeHtml,
    sha256Fallback,
    generateSalt,
    hashPin,
    safeEqual,
    validateOrgInput,
    getLockoutRemainingMs,
    recordFailedLogin,
    resetLoginGuard,
    getNextOrderId,
    calculateFinanceReport,
    createMemoCache,
    isLowStock,
    sanitizeParsedJson,
    validateBackupPayload,
    normalizeTheme
  };
});
