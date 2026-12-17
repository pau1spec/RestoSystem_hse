(function () {
  'use strict';

  const {
    NEXT_TABLE_STATUS,
    MAX_LOGIN_ATTEMPTS,
    escapeHtml,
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
    validateBackupPayload,
    normalizeTheme
  } = window.AuraCore;

  // ================= 0. TOASTS & STORAGE =================
  const toastContainer = document.getElementById('toast-container');

  function showToast(message, type = 'info') {
    const el = document.createElement('div');
    el.className = `toast ${type}`;
    el.textContent = message;
    toastContainer.appendChild(el);
    setTimeout(() => el.remove(), 3400);
  }

  function safeReadJson(key, fallback) {
    try {
      const raw = localStorage.getItem(key);
      return raw ? JSON.parse(raw) : fallback;
    } catch (e) {
      return fallback;
    }
  }

  // ================= 1. MULTI-TENANT ORGANIZATIONS =================
  // ПИН-коды хранятся только как salted SHA-256 хеш (демо: 1234 и 0000)
  const defaultOrganizations = [
    {
      id: 'org-aura-main',
      name: 'AURA Grand Bistro',
      legalName: 'ООО «АУРА ГРУПП»',
      inn: '7704123456',
      city: 'Москва, Патриаршие',
      taxRate: 6,
      pinSalt: 'aura-demo-salt-v3-main',
      pinHash: '42d2f7efb9f33f1939fa29ea01dfcc4b2d593bf83b96b2262631d75ff7e28b34',
      baseMonthlyRevenue: 2450000
    },
    {
      id: 'org-seafood-bar',
      name: 'Ocean & Wine Bar',
      legalName: 'ИП Смирнов А. В.',
      inn: '781209876543',
      city: 'Санкт-Петербург, Рубинштейна',
      taxRate: 15,
      pinSalt: 'ocean-demo-salt-v3-spb',
      pinHash: '9927fdad4792a99c576c5ad32c6cd41b7914c765b069b6b292c73320a7778b59',
      baseMonthlyRevenue: 1680000
    }
  ];

  let organizations = safeReadJson('aura_organizations', null);
  if (!Array.isArray(organizations) || organizations.length === 0) {
    organizations = defaultOrganizations;
  }

  let currentOrgId = localStorage.getItem('aura_active_org_id') || null;
  let loginGuardState = safeReadJson('aura_login_guard', resetLoginGuard());
  let lockoutTimer = null;

  async function migratePlaintextPins() {
    let changed = false;
    for (const org of organizations) {
      if (org && typeof org.pin === 'string' && !org.pinHash) {
        const salt = generateSalt();
        org.pinSalt = salt;
        org.pinHash = await hashPin(org.pin, salt);
        delete org.pin;
        changed = true;
      }
    }
    if (changed) {
      localStorage.setItem('aura_organizations', JSON.stringify(organizations));
    }
  }

  const authScreen = document.getElementById('auth-screen');
  const appLayout = document.getElementById('app-layout');
  const tabLoginBtn = document.getElementById('tab-login-btn');
  const tabRegisterBtn = document.getElementById('tab-register-btn');
  const loginForm = document.getElementById('login-form');
  const registerForm = document.getElementById('register-form');
  const loginSelect = document.getElementById('login-restaurant-select');
  const loginErrorEl = document.getElementById('login-error');
  const loginSubmitBtn = document.getElementById('login-submit-btn');
  const registerErrorEl = document.getElementById('register-error');
  const logoutBtn = document.getElementById('logout-btn');

  function setFormError(el, msg) {
    if (!msg) {
      el.textContent = '';
      el.classList.add('hidden');
      return;
    }
    el.textContent = msg;
    el.classList.remove('hidden');
  }

  function updateLockoutUI() {
    if (lockoutTimer) {
      clearInterval(lockoutTimer);
      lockoutTimer = null;
    }
    const tick = () => {
      const remMs = getLockoutRemainingMs(loginGuardState);
      if (remMs > 0) {
        const secs = Math.ceil(remMs / 1000);
        loginSubmitBtn.disabled = true;
        setFormError(loginErrorEl, `Слишком много неверных попыток. Повторите через ${secs} сек.`);
      } else {
        loginSubmitBtn.disabled = false;
        if (loginErrorEl.textContent.startsWith('Слишком много')) {
          setFormError(loginErrorEl, '');
        }
        if (lockoutTimer) {
          clearInterval(lockoutTimer);
          lockoutTimer = null;
        }
      }
    };
    tick();
    if (getLockoutRemainingMs(loginGuardState) > 0) {
      lockoutTimer = setInterval(tick, 500);
    }
  }

  function initAuth() {
    if (currentOrgId && organizations.some(o => o.id === currentOrgId)) {
      authScreen.classList.add('hidden');
      appLayout.classList.remove('hidden');
      loadActiveRestaurantData();
    } else {
      authScreen.classList.remove('hidden');
      appLayout.classList.add('hidden');
      populateLoginSelect();
      updateLockoutUI();
    }
  }

  function populateLoginSelect() {
    loginSelect.innerHTML = '';
    organizations.forEach(org => {
      const opt = document.createElement('option');
      opt.value = org.id;
      opt.textContent = `${org.name} — ${org.city}`;
      loginSelect.appendChild(opt);
    });
  }

  // Быстрая подстановка демо-данных на экране входа
  document.querySelectorAll('[data-demo-org]').forEach(btn => {
    btn.addEventListener('click', () => {
      const orgId = btn.dataset.demoOrg;
      const pin = btn.dataset.demoPin;
      if (organizations.some(o => o.id === orgId)) {
        loginSelect.value = orgId;
      }
      document.getElementById('login-pin').value = pin;
      document.getElementById('login-pin').focus();
    });
  });

  tabLoginBtn.addEventListener('click', () => {
    tabLoginBtn.classList.add('active');
    tabRegisterBtn.classList.remove('active');
    loginForm.classList.add('active');
    registerForm.classList.remove('active');
    setFormError(registerErrorEl, '');
    updateLockoutUI();
  });

  tabRegisterBtn.addEventListener('click', () => {
    tabRegisterBtn.classList.add('active');
    tabLoginBtn.classList.remove('active');
    registerForm.classList.add('active');
    loginForm.classList.remove('active');
    setFormError(loginErrorEl, '');
  });

  loginForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    if (getLockoutRemainingMs(loginGuardState) > 0) {
      updateLockoutUI();
      return;
    }

    const selectedId = loginSelect.value;
    const pinInput = document.getElementById('login-pin').value.trim();
    const org = organizations.find(o => o.id === selectedId);
    if (!org) {
      setFormError(loginErrorEl, 'Заведение не найдено.');
      return;
    }

    const candidateHash = await hashPin(pinInput, org.pinSalt || '');
    const isValid = org.pinHash ? safeEqual(candidateHash, org.pinHash) : false;

    if (isValid) {
      loginGuardState = resetLoginGuard();
      localStorage.setItem('aura_login_guard', JSON.stringify(loginGuardState));
      setFormError(loginErrorEl, '');
      currentOrgId = org.id;
      localStorage.setItem('aura_active_org_id', currentOrgId);
      authScreen.classList.add('hidden');
      appLayout.classList.remove('hidden');
      loadActiveRestaurantData();
      loginForm.reset();
      showToast(`Вы вошли в «${org.name}»`, 'success');
    } else {
      loginGuardState = recordFailedLogin(loginGuardState);
      localStorage.setItem('aura_login_guard', JSON.stringify(loginGuardState));
      if (getLockoutRemainingMs(loginGuardState) > 0) {
        updateLockoutUI();
      } else {
        const left = MAX_LOGIN_ATTEMPTS - loginGuardState.attempts;
        setFormError(loginErrorEl, `Неверный ПИН-код. Осталось попыток: ${left}`);
      }
      document.getElementById('login-pin').value = '';
    }
  });

  registerForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const check = validateOrgInput({
      name: document.getElementById('reg-brand-name').value,
      legalName: document.getElementById('reg-legal-name').value,
      inn: document.getElementById('reg-inn').value,
      city: document.getElementById('reg-city').value,
      taxRate: document.getElementById('reg-tax-type').value,
      pin: document.getElementById('reg-pin').value
    });

    if (!check.ok) {
      setFormError(registerErrorEl, check.errors[0]);
      return;
    }

    setFormError(registerErrorEl, '');
    const salt = generateSalt();
    const pinHash = await hashPin(check.value.pin, salt);

    const newOrg = {
      id: `org-${Date.now()}`,
      name: check.value.name,
      legalName: check.value.legalName,
      inn: check.value.inn,
      city: check.value.city,
      taxRate: check.value.taxRate,
      pinSalt: salt,
      pinHash,
      baseMonthlyRevenue: 1200000
    };

    organizations.push(newOrg);
    localStorage.setItem('aura_organizations', JSON.stringify(organizations));

    currentOrgId = newOrg.id;
    localStorage.setItem('aura_active_org_id', currentOrgId);
    authScreen.classList.add('hidden');
    appLayout.classList.remove('hidden');
    loadActiveRestaurantData();
    registerForm.reset();
    showToast(`Филиал «${newOrg.name}» создан`, 'success');
  });

  logoutBtn.addEventListener('click', () => {
    if (confirm('Выйти в меню выбора заведения?')) {
      currentOrgId = null;
      localStorage.removeItem('aura_active_org_id');
      initAuth();
    }
  });

  // ================= 2. ДАННЫЕ РЕСТОРАНА И LRU-КЕШ =================
  let elements = [];
  let menuItems = [];
  let inventory = [];
  let bookings = [];
  let expenses = [];
  let orders = [];
  let shiftRevenue = 0;
  let activeOrg = null;

  const financeCache = createMemoCache(24);
  let dataVersion = 0;


  function invalidateFinanceCache() {
    dataVersion += 1;
    financeCache.clear();
  }

  function loadActiveRestaurantData() {
    activeOrg = organizations.find(o => o.id === currentOrgId) || organizations[0];

    document.getElementById('active-resto-name').textContent = activeOrg.name;
    document.getElementById('active-resto-legal').textContent = `${activeOrg.legalName} · ИНН ${activeOrg.inn}`;
    document.getElementById('active-resto-monogram').textContent = activeOrg.name.charAt(0).toUpperCase();
    document.getElementById('venue-city-label').textContent = `${activeOrg.city} · ${activeOrg.legalName}`;
    document.getElementById('finance-legal-sub').textContent = `${activeOrg.legalName} (ИНН: ${activeOrg.inn}) · Ставка ${activeOrg.taxRate}%`;
    document.getElementById('modal-resto-brand').textContent = activeOrg.name.toUpperCase();
    document.getElementById('fin-tax-label').textContent = `Налог (${activeOrg.taxRate}%)`;

    elements = safeReadJson(`aura_${currentOrgId}_elements`, getDefaultElements());
    menuItems = safeReadJson(`aura_${currentOrgId}_menu`, getDefaultMenu());
    inventory = safeReadJson(`aura_${currentOrgId}_inventory`, getDefaultInventory());
    bookings = safeReadJson(`aura_${currentOrgId}_bookings`, []);
    expenses = safeReadJson(`aura_${currentOrgId}_expenses`, getDefaultExpenses());
    orders = safeReadJson(`aura_${currentOrgId}_orders`, []);
    shiftRevenue = Number(localStorage.getItem(`aura_${currentOrgId}_shift_rev`)) || 0;

    invalidateFinanceCache();
    renderFloorplan();
    renderOrders();
    renderMenu();
    renderKDS();
    renderInventory();
    renderBookings();
    renderFinanceReport();
    updateKPI();
  }

  function saveData() {
    if (!currentOrgId) return;
    localStorage.setItem(`aura_${currentOrgId}_elements`, JSON.stringify(elements));
    localStorage.setItem(`aura_${currentOrgId}_menu`, JSON.stringify(menuItems));
    localStorage.setItem(`aura_${currentOrgId}_inventory`, JSON.stringify(inventory));
    localStorage.setItem(`aura_${currentOrgId}_bookings`, JSON.stringify(bookings));
    localStorage.setItem(`aura_${currentOrgId}_expenses`, JSON.stringify(expenses));
    localStorage.setItem(`aura_${currentOrgId}_orders`, JSON.stringify(orders));
    localStorage.setItem(`aura_${currentOrgId}_shift_rev`, String(shiftRevenue));
    invalidateFinanceCache();
    updateKPI();
  }

  function getDefaultElements() {
    return [
      { id: 'arch-1', type: 'bar', label: 'BAR LOUNGE', x: 40, y: 28, w: 310, h: 66, isTable: false },
      { id: 'arch-2', type: 'stage', label: 'VIP TERRACE', x: 700, y: 28, w: 230, h: 72, isTable: false },
      { id: 'arch-3', type: 'entry', label: 'RECEPTION & HOSTESS', x: 40, y: 468, w: 220, h: 58, isTable: false },
      { id: 1, type: 'table-round', label: 'Стол 1', seats: 2, status: 'free', shape: 'round', x: 70, y: 160, w: 92, h: 92, isTable: true },
      { id: 2, type: 'table-rect', label: 'Стол 2', seats: 4, status: 'busy', shape: 'rect', x: 220, y: 160, w: 126, h: 90, isTable: true },
      { id: 3, type: 'table-rect', label: 'Стол 3', seats: 4, status: 'free', shape: 'rect', x: 400, y: 160, w: 126, h: 90, isTable: true },
      { id: 4, type: 'table-round', label: 'Стол 4', seats: 6, status: 'reserved', shape: 'round', x: 580, y: 154, w: 104, h: 104, isTable: true },
      { id: 5, type: 'table-rect', label: 'Стол 5', seats: 6, status: 'free', shape: 'rect', x: 740, y: 160, w: 146, h: 90, isTable: true }
    ];
  }

  function getDefaultMenu() {
    return [
      { id: 1, title: 'Тартар из тунца Блюфин', category: 'Закуски', price: 1250 },
      { id: 2, title: 'Стейк Рибай Prime Dry-Aged', category: 'Горячее', price: 3400 },
      { id: 3, title: 'Ризотто с белыми грибами и трюфелем', category: 'Горячее', price: 1150 },
      { id: 4, title: 'Шоколадный фондан с ванилью', category: 'Десерты', price: 650 },
      { id: 5, title: 'Коктейль Old Fashioned Grand', category: 'Бар & Винная карта', price: 850 }
    ];
  }

  function getDefaultInventory() {
    return [
      { id: 1, name: 'Стейки Рибай (Prime)', amount: 14.5, unit: 'кг', minAlert: 5 },
      { id: 2, name: 'Филе тунца Bluefin', amount: 3.2, unit: 'кг', minAlert: 4 },
      { id: 3, name: 'Бурбон Grand Reserve', amount: 8, unit: 'бут', minAlert: 3 }
    ];
  }

  function getDefaultExpenses() {
    return [
      { id: 1, title: 'Аренда помещений', category: 'Аренда', amount: 320000, date: '2026-09-01' },
      { id: 2, title: 'ФОТ Персонала (Аванс)', category: 'ФОТ', amount: 440000, date: '2026-09-05' },
      { id: 3, title: 'Закупка продуктов и бара', category: 'Сырье', amount: 180000, date: '2026-09-07' }
    ];
  }

  // ================= 3. ТЕМА (МГНОВЕННАЯ, БЕЗ ФРИЗОВ И ЗАЛИПАНИЯ) =================
  const htmlTag = document.documentElement;
  const themeLightBtn = document.getElementById('theme-light-btn');
  const themeDarkBtn = document.getElementById('theme-dark-btn');
  const authThemeToggleBtn = document.getElementById('auth-theme-toggle-btn');
  const authThemeLabel = document.getElementById('auth-theme-label');

  function applyTheme(theme) {
    const next = normalizeTheme(theme);
    htmlTag.setAttribute('data-theme', next);
    localStorage.setItem('aura_theme', next);

    themeLightBtn.classList.toggle('active', next === 'light');
    themeDarkBtn.classList.toggle('active', next === 'dark');
    authThemeLabel.textContent = next === 'dark' ? 'Светлая тема' : 'Тёмная тема';
  }

  applyTheme(localStorage.getItem('aura_theme') || 'dark');

  themeLightBtn.addEventListener('click', () => applyTheme('light'));
  themeDarkBtn.addEventListener('click', () => applyTheme('dark'));
  authThemeToggleBtn.addEventListener('click', () => {
    const current = htmlTag.getAttribute('data-theme');
    applyTheme(current === 'dark' ? 'light' : 'dark');
  });

  // Закрытие модалок по Escape и клику по оверлею
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
      document.querySelectorAll('.modal.active').forEach(m => m.classList.remove('active'));
    }
  });
  document.querySelectorAll('.modal').forEach(modal => {
    modal.addEventListener('click', (e) => {
      if (e.target === modal) modal.classList.remove('active');
    });
  });

  // ================= 4. НАВИГАЦИЯ =================
  const navButtons = document.querySelectorAll('.nav-btn');
  const tabPanes = document.querySelectorAll('.tab-pane');

  navButtons.forEach(btn => {
    btn.addEventListener('click', () => {
      navButtons.forEach(b => b.classList.remove('active'));
      tabPanes.forEach(p => p.classList.remove('active'));

      btn.classList.add('active');
      document.getElementById(`tab-${btn.dataset.tab}`).classList.add('active');

      if (btn.dataset.tab === 'kds') renderKDS();
      if (btn.dataset.tab === 'inventory') renderInventory();
      if (btn.dataset.tab === 'booking') renderBookings();
      if (btn.dataset.tab === 'finance') renderFinanceReport();
    });
  });

  function updateKPI() {
    document.getElementById('daily-revenue').textContent = `${shiftRevenue.toLocaleString('ru-RU')} ₽`;
    const paid = orders.filter(o => o.status === 'Оплачен');
    const avg = paid.length > 0 ? Math.round(shiftRevenue / paid.length) : 2400;
    document.getElementById('avg-check').textContent = `${avg.toLocaleString('ru-RU')} ₽`;

    const tablesOnly = elements.filter(el => el.isTable);
    const busyCount = tablesOnly.filter(t => t.status === 'busy').length;
    const occ = tablesOnly.length > 0 ? Math.round((busyCount / tablesOnly.length) * 100) : 0;
    document.getElementById('hall-occupancy').textContent = `${occ}%`;

    const cookingCount = orders.filter(o => o.status === 'Готовится').length;
    document.getElementById('kds-badge').textContent = String(cookingCount);
  }

  // ================= 5. ФИНАНСОВАЯ ОТЧЕТНОСТЬ (P&L) =================
  let currentFinancePeriod = 'month';
  const finTurnoverEl = document.getElementById('fin-turnover');
  const finExpensesEl = document.getElementById('fin-total-expenses');
  const finNetProfitEl = document.getElementById('fin-net-profit');
  const finMarginEl = document.getElementById('fin-margin');
  const finTaxEl = document.getElementById('fin-tax');
  const finEbitdaEl = document.getElementById('fin-ebitda');
  const finOrdersCountEl = document.getElementById('fin-orders-count');
  const breakdownContainer = document.getElementById('expense-breakdown-bars');
  const expensesTableBody = document.getElementById('expenses-table-body');

  const expenseModal = document.getElementById('expense-modal');
  const openExpenseBtn = document.getElementById('open-expense-modal-btn');
  const closeExpenseBtn = document.getElementById('close-expense-modal');
  const expenseForm = document.getElementById('expense-form');
  const clearExpensesBtn = document.getElementById('clear-expenses-btn');

  function getCachedFinance(period) {
    const cacheKey = `${currentOrgId}:${period}:${dataVersion}`;
    const cached = financeCache.get(cacheKey);
    if (cached !== undefined) {
      updateCacheTelemetryUI();
      return cached;
    }
    const computed = calculateFinanceReport({
      activeOrg,
      shiftRevenue,
      expenses,
      orders,
      period
    });
    financeCache.set(cacheKey, computed);
    return computed;
  }

  function renderFinanceReport() {
    if (!activeOrg) return;
    const report = getCachedFinance(currentFinancePeriod);

    finTurnoverEl.textContent = `${report.revenueTotal.toLocaleString('ru-RU')} ₽`;
    finExpensesEl.textContent = `${report.totalExpenses.toLocaleString('ru-RU')} ₽`;
    finNetProfitEl.textContent = `${report.netProfit.toLocaleString('ru-RU')} ₽`;
    finTaxEl.textContent = `${report.tax.toLocaleString('ru-RU')} ₽`;
    finEbitdaEl.textContent = `EBITDA: ${report.ebitda.toLocaleString('ru-RU')} ₽`;
    finMarginEl.textContent = `Рентабельность: ${report.margin}%`;
    finOrdersCountEl.textContent = String(report.closedOrdersCount);

    breakdownContainer.innerHTML = '';
    report.categoryBreakdown.forEach(({ category, sum, pct }) => {
      const row = document.createElement('div');
      row.className = 'expense-bar-item';
      row.innerHTML = `
        <div class="exp-bar-header">
          <span><strong>${escapeHtml(category)}</strong> (${pct}%)</span>
          <span class="tabular">${sum.toLocaleString('ru-RU')} ₽</span>
        </div>
        <div class="exp-progress-bg">
          <div class="exp-progress-fill"></div>
        </div>
      `;
      row.querySelector('.exp-progress-fill').style.width = `${pct}%`;
      breakdownContainer.appendChild(row);
    });

    expensesTableBody.innerHTML = '';
    expenses.forEach(exp => {
      const tr = document.createElement('tr');
      tr.innerHTML = `
        <td><strong>${escapeHtml(exp.title)}</strong></td>
        <td><span class="status-badge badge-warn">${escapeHtml(exp.category)}</span></td>
        <td><strong class="expense-amount">${Number(exp.amount).toLocaleString('ru-RU')} ₽</strong></td>
        <td class="cell-muted tabular">${escapeHtml(exp.date)}</td>
      `;
      expensesTableBody.appendChild(tr);
    });
  }

  document.querySelectorAll('[data-period]').forEach(btn => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('[data-period]').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      currentFinancePeriod = btn.dataset.period;
      renderFinanceReport();
    });
  });

  openExpenseBtn.addEventListener('click', () => expenseModal.classList.add('active'));
  closeExpenseBtn.addEventListener('click', () => expenseModal.classList.remove('active'));

  expenseForm.addEventListener('submit', (e) => {
    e.preventDefault();
    const amount = Number(document.getElementById('exp-amount').value);
    if (!Number.isFinite(amount) || amount < 100) {
      showToast('Введите сумму расхода от 100 ₽', 'error');
      return;
    }
    expenses.unshift({
      id: Date.now(),
      title: document.getElementById('exp-title').value.trim(),
      category: document.getElementById('exp-category').value,
      amount,
      date: new Date().toISOString().split('T')[0]
    });
    saveData();
    renderFinanceReport();
    expenseModal.classList.remove('active');
    expenseForm.reset();
    showToast('Расход учтён в P&L', 'success');
  });

  clearExpensesBtn.addEventListener('click', () => {
    if (confirm('Сбросить расходы к демонстрационным?')) {
      expenses = getDefaultExpenses();
      saveData();
      renderFinanceReport();
    }
  });

  // ================= 6. 2D ПЛАН ЗАЛА =================
  let isEditMode = false;
  const floorplanCanvas = document.getElementById('floorplan-canvas');
  const toggleEditBtn = document.getElementById('toggle-edit-mode-btn');
  const editModeText = document.getElementById('edit-mode-text');
  const modeBadge = document.getElementById('mode-badge');
  const freeAllTablesBtn = document.getElementById('free-all-tables-btn');

  function renderFloorplan() {
    floorplanCanvas.innerHTML = '';

    elements.forEach(item => {
      const el = document.createElement('div');
      el.className = `plan-item ${item.isTable ? 'table-node' : 'arch-zone'}`;
      el.dataset.id = String(item.id);

      if (item.isTable) {
        el.classList.add(`shape-${item.shape}`);
        el.classList.add(`status-${item.status}`);
      } else {
        el.classList.add(`arch-${item.type}`);
      }

      el.style.left = `${Number(item.x) || 0}px`;
      el.style.top = `${Number(item.y) || 0}px`;
      el.style.width = `${Number(item.w) || 90}px`;
      el.style.height = `${Number(item.h) || 90}px`;

      el.innerHTML = `
        <div class="item-title">${escapeHtml(item.label)}</div>
        ${item.isTable ? `<div class="item-sub">${escapeHtml(item.seats)} мест</div>` : ''}
        <button type="button" class="delete-item-btn" data-action="delete-plan-item" data-id="${escapeHtml(item.id)}" aria-label="Удалить">&times;</button>
      `;

      el.addEventListener('click', (e) => {
        if (e.target.closest('[data-action="delete-plan-item"]')) return;
        if (isEditMode || !item.isTable) return;
        item.status = NEXT_TABLE_STATUS[item.status] || 'free';
        saveData();
        renderFloorplan();
        populateTableSelects();
      });

      setupDragAndDrop(el, item);
      floorplanCanvas.appendChild(el);
    });
  }

  floorplanCanvas.addEventListener('click', (e) => {
    const delBtn = e.target.closest('[data-action="delete-plan-item"]');
    if (!delBtn) return;
    e.stopPropagation();
    const id = delBtn.dataset.id;
    if (confirm('Удалить объект со схемы зала?')) {
      elements = elements.filter(el => String(el.id) !== String(id));
      saveData();
      renderFloorplan();
      populateTableSelects();
    }
  });

  function setupDragAndDrop(el, item) {
    let isDragging = false, startX = 0, startY = 0, initX = 0, initY = 0;

    el.addEventListener('pointerdown', (e) => {
      if (!isEditMode || e.target.closest('[data-action="delete-plan-item"]')) return;
      isDragging = true;
      startX = e.clientX;
      startY = e.clientY;
      initX = item.x;
      initY = item.y;
      if (el.setPointerCapture) el.setPointerCapture(e.pointerId);

      function onMove(m) {
        if (!isDragging) return;
        let nx = Math.round((initX + (m.clientX - startX)) / 10) * 10;
        let ny = Math.round((initY + (m.clientY - startY)) / 10) * 10;
        nx = Math.max(0, Math.min(nx, floorplanCanvas.clientWidth - item.w));
        ny = Math.max(0, Math.min(ny, floorplanCanvas.clientHeight - item.h));
        item.x = nx;
        item.y = ny;
        el.style.left = `${nx}px`;
        el.style.top = `${ny}px`;
      }

      function onUp() {
        if (isDragging) {
          isDragging = false;
          saveData();
          window.removeEventListener('pointermove', onMove);
          window.removeEventListener('pointerup', onUp);
        }
      }

      window.addEventListener('pointermove', onMove);
      window.addEventListener('pointerup', onUp);
    });
  }

  toggleEditBtn.addEventListener('click', () => {
    isEditMode = !isEditMode;
    floorplanCanvas.classList.toggle('edit-mode', isEditMode);
    editModeText.textContent = isEditMode ? 'Сохранить план' : 'Режим конструктора';
    modeBadge.textContent = isEditMode
      ? 'Конструктор: перетаскивайте столы и зоны'
      : 'Режим обслуживания: клик меняет статус стола';
    modeBadge.classList.toggle('edit-active', isEditMode);
  });

  freeAllTablesBtn.addEventListener('click', () => {
    if (confirm('Сбросить все столы в статус Свободен?')) {
      elements.forEach(t => { if (t.isTable) t.status = 'free'; });
      saveData();
      renderFloorplan();
    }
  });

  // ================= 7. KDS =================
  const kdsContainer = document.getElementById('kds-container');

  function renderKDS() {
    kdsContainer.innerHTML = '';
    const cookingOrders = orders.filter(o => o.status === 'Готовится');

    if (cookingOrders.length === 0) {
      kdsContainer.innerHTML = `<div class="kds-empty">Все блюда приготовлены. Активных тикетов на кухне нет.</div>`;
      return;
    }

    cookingOrders.forEach(order => {
      const elapsedSec = Math.floor((Date.now() - (order.createdAt || Date.now())) / 1000);
      const mins = Math.floor(elapsedSec / 60);
      const secs = elapsedSec % 60;
      const timeFormatted = `${mins}:${secs < 10 ? '0' : ''}${secs}`;

      let timeClass = '';
      if (mins >= 10) timeClass = 'time-alert';
      else if (mins >= 5) timeClass = 'time-warning';

      const card = document.createElement('div');
      card.className = `kds-card ${timeClass}`;
      card.innerHTML = `
        <div>
          <div class="kds-card-head">
            <div class="kds-table-title">Стол #${escapeHtml(order.tableId)}</div>
            <div class="kds-timer tabular">${escapeHtml(timeFormatted)}</div>
          </div>
          <ul class="kds-items-list">
            ${order.items.map(dish => `<li><span class="kds-bullet"></span><strong>${escapeHtml(dish)}</strong></li>`).join('')}
          </ul>
        </div>
        <button type="button" class="btn btn-primary w-full" data-action="mark-ready" data-id="${escapeHtml(order.id)}">Готово · Выдать в зал</button>
      `;
      kdsContainer.appendChild(card);
    });
  }

  kdsContainer.addEventListener('click', (e) => {
    const btn = e.target.closest('[data-action="mark-ready"]');
    if (!btn) return;
    const id = Number(btn.dataset.id);
    const order = orders.find(o => o.id === id);
    if (order) {
      order.status = 'Подан';
      saveData();
      renderKDS();
      renderOrders();
      showToast(`Заказ #${order.id} выдан в зал`, 'success');
    }
  });

  setInterval(() => {
    const activeTab = document.querySelector('.nav-btn.active')?.dataset?.tab;
    if (activeTab === 'kds') renderKDS();
  }, 1000);

  // ================= 8. БРОНИРОВАНИЕ =================
  const bookingList = document.getElementById('booking-list');
  const bookingModal = document.getElementById('booking-modal');
  const openBookingBtn = document.getElementById('open-booking-modal-btn');
  const closeBookingBtn = document.getElementById('close-booking-modal');
  const bookingForm = document.getElementById('booking-form');
  const bookingTableSelect = document.getElementById('booking-table-select');

  function renderBookings() {
    bookingList.innerHTML = '';
    if (bookings.length === 0) {
      bookingList.innerHTML = `<tr><td colspan="7" class="empty-cell">Нет активных броней</td></tr>`;
      return;
    }

    bookings.forEach(b => {
      const table = elements.find(el => el.id === b.tableId);
      const initial = (b.name || 'Г').trim().charAt(0).toUpperCase();
      const row = document.createElement('tr');
      row.innerHTML = `
        <td>
          <div class="guest-cell">
            <span class="guest-avatar">${escapeHtml(initial)}</span>
            <strong>${escapeHtml(b.name)}</strong>
          </div>
        </td>
        <td class="tabular">${escapeHtml(b.phone)}</td>
        <td><span class="order-code">Стол ${escapeHtml(b.tableId)}</span></td>
        <td class="tabular"><strong>${escapeHtml(b.time)}</strong></td>
        <td>${escapeHtml(table ? table.seats : 4)} чел.</td>
        <td class="cell-muted">${escapeHtml(b.comment || '—')}</td>
        <td class="text-right">
          <button type="button" class="btn btn-xs btn-outline" data-action="cancel-booking" data-id="${escapeHtml(b.id)}">Снять бронь</button>
        </td>
      `;
      bookingList.appendChild(row);
    });
  }

  bookingList.addEventListener('click', (e) => {
    const btn = e.target.closest('[data-action="cancel-booking"]');
    if (!btn) return;
    const id = Number(btn.dataset.id);
    const b = bookings.find(item => item.id === id);
    if (b && confirm('Отменить данную бронь?')) {
      const table = elements.find(el => el.id === b.tableId);
      if (table) table.status = 'free';
      bookings = bookings.filter(item => item.id !== id);
      saveData();
      renderBookings();
      renderFloorplan();
    }
  });

  openBookingBtn.addEventListener('click', () => {
    populateTableSelects();
    bookingModal.classList.add('active');
  });
  closeBookingBtn.addEventListener('click', () => bookingModal.classList.remove('active'));

  bookingForm.addEventListener('submit', (e) => {
    e.preventDefault();
    const tableId = Number(bookingTableSelect.value);

    bookings.push({
      id: Date.now(),
      name: document.getElementById('booking-name').value.trim(),
      phone: document.getElementById('booking-phone').value.trim(),
      tableId,
      time: document.getElementById('booking-time').value,
      comment: document.getElementById('booking-comment').value.trim()
    });

    const table = elements.find(el => el.id === tableId);
    if (table) table.status = 'reserved';

    saveData();
    renderBookings();
    renderFloorplan();
    bookingModal.classList.remove('active');
    bookingForm.reset();
    showToast('Бронь оформлена', 'success');
  });

  // ================= 9. СКЛАД =================
  const inventoryContainer = document.getElementById('inventory-container');
  const inventoryModal = document.getElementById('inventory-modal');
  const openInventoryBtn = document.getElementById('open-ingredient-modal-btn');
  const closeInventoryBtn = document.getElementById('close-inventory-modal');
  const inventoryForm = document.getElementById('inventory-form');

  function renderInventory() {
    inventoryContainer.innerHTML = '';
    inventory.forEach(item => {
      const low = isLowStock(item);
      const ratio = item.minAlert > 0 ? Math.min(100, Math.round((Number(item.amount) / (Number(item.minAlert) * 2.5)) * 100)) : 100;
      const card = document.createElement('div');
      card.className = `inv-card ${low ? 'low-stock' : ''}`;
      card.innerHTML = `
        <div class="low-stock-head">
          <div class="inv-title">${escapeHtml(item.name)}</div>
          ${low ? `<span class="status-badge badge-danger">Дефицит</span>` : `<span class="status-badge badge-free">Норма</span>`}
        </div>
        <div class="inv-qty tabular">${escapeHtml(item.amount)} <small class="stock-unit-label">${escapeHtml(item.unit)}</small></div>
        <div class="stock-bar-bg"><div class="stock-bar-fill"></div></div>
        <div class="stock-limit">Мин. лимит: ${escapeHtml(item.minAlert)} ${escapeHtml(item.unit)}</div>
        <div class="stock-actions">
          <button type="button" class="btn btn-xs btn-outline" data-action="sub-stock" data-id="${escapeHtml(item.id)}">- 1</button>
          <button type="button" class="btn btn-xs btn-secondary flex-1" data-action="add-stock" data-id="${escapeHtml(item.id)}">+ 5 ${escapeHtml(item.unit)}</button>
          <button type="button" class="btn btn-xs btn-outline" data-action="delete-stock" data-id="${escapeHtml(item.id)}" aria-label="Удалить">&times;</button>
        </div>
      `;
      card.querySelector('.stock-bar-fill').style.width = `${Math.max(6, ratio)}%`;
      inventoryContainer.appendChild(card);
    });
  }

  inventoryContainer.addEventListener('click', (e) => {
    const addBtn = e.target.closest('[data-action="add-stock"]');
    if (addBtn) {
      const item = inventory.find(i => i.id === Number(addBtn.dataset.id));
      if (item) {
        item.amount = Math.round((Number(item.amount) + 5) * 10) / 10;
        saveData();
        renderInventory();
      }
      return;
    }
    const subBtn = e.target.closest('[data-action="sub-stock"]');
    if (subBtn) {
      const item = inventory.find(i => i.id === Number(subBtn.dataset.id));
      if (item) {
        item.amount = Math.max(0, Math.round((Number(item.amount) - 1) * 10) / 10);
        saveData();
        renderInventory();
      }
      return;
    }
    const delBtn = e.target.closest('[data-action="delete-stock"]');
    if (delBtn) {
      if (confirm('Удалить позицию из учета?')) {
        inventory = inventory.filter(i => i.id !== Number(delBtn.dataset.id));
        saveData();
        renderInventory();
      }
    }
  });

  openInventoryBtn.addEventListener('click', () => inventoryModal.classList.add('active'));
  closeInventoryBtn.addEventListener('click', () => inventoryModal.classList.remove('active'));

  inventoryForm.addEventListener('submit', (e) => {
    e.preventDefault();
    inventory.push({
      id: Date.now(),
      name: document.getElementById('stock-name').value.trim(),
      amount: Number(document.getElementById('stock-amount').value),
      unit: document.getElementById('stock-unit').value,
      minAlert: Number(document.getElementById('stock-min').value)
    });
    saveData();
    renderInventory();
    inventoryModal.classList.remove('active');
    inventoryForm.reset();
    showToast('Позиция оприходована', 'success');
  });

  // ================= 10. КАССА И ЗАКАЗЫ =================
  let currentOrderFilter = 'all';
  const ordersList = document.getElementById('orders-list');
  const clearCompletedBtn = document.getElementById('clear-completed-orders-btn');
  const receiptModal = document.getElementById('receipt-modal');
  const receiptContent = document.getElementById('receipt-content');

  document.getElementById('close-receipt-modal').addEventListener('click', () => receiptModal.classList.remove('active'));
  document.getElementById('receipt-done-btn').addEventListener('click', () => receiptModal.classList.remove('active'));
  document.getElementById('receipt-print-btn').addEventListener('click', () => window.print());

  function renderOrders() {
    ordersList.innerHTML = '';
    const filtered = orders.filter(o => currentOrderFilter === 'all' || o.status === currentOrderFilter);

    if (filtered.length === 0) {
      ordersList.innerHTML = `<tr><td colspan="6" class="empty-cell">Счетов по выбранному фильтру нет</td></tr>`;
      return;
    }

    filtered.forEach(order => {
      const badgeClass = order.status === 'Готовится'
        ? 'badge-warn'
        : order.status === 'Подан'
          ? 'badge-danger'
          : 'badge-free';

      const row = document.createElement('tr');
      row.innerHTML = `
        <td><span class="order-code">#${escapeHtml(order.id)}</span></td>
        <td>Стол ${escapeHtml(order.tableId)}</td>
        <td>${escapeHtml(order.items.join(', '))}</td>
        <td class="tabular"><strong>${Number(order.total).toLocaleString('ru-RU')} ₽</strong></td>
        <td><span class="status-badge ${badgeClass}">${escapeHtml(order.status)}</span></td>
        <td class="text-right">
          ${order.status !== 'Оплачен'
            ? `<button type="button" class="btn btn-xs btn-primary" data-action="pay-order" data-id="${escapeHtml(order.id)}">Оплатить</button>`
            : `<button type="button" class="btn btn-xs btn-secondary" data-action="receipt-order" data-id="${escapeHtml(order.id)}">Чек</button>`}
          <button type="button" class="btn btn-xs btn-outline" data-action="delete-order" data-id="${escapeHtml(order.id)}" aria-label="Удалить">&times;</button>
        </td>
      `;
      ordersList.appendChild(row);
    });
  }

  ordersList.addEventListener('click', (e) => {
    const payBtn = e.target.closest('[data-action="pay-order"]');
    if (payBtn) {
      const order = orders.find(o => o.id === Number(payBtn.dataset.id));
      if (!order) return;
      order.status = 'Оплачен';
      shiftRevenue += Number(order.total) || 0;
      const table = elements.find(el => el.isTable && el.id === order.tableId);
      if (table) table.status = 'free';
      saveData();
      renderOrders();
      renderFloorplan();
      renderKDS();
      renderFinanceReport();
      showToast(`Счет #${order.id} оплачен`, 'success');
      return;
    }

    const receiptBtn = e.target.closest('[data-action="receipt-order"]');
    if (receiptBtn) {
      const order = orders.find(o => o.id === Number(receiptBtn.dataset.id));
      if (!order) return;
      receiptContent.textContent = [
        '====================================',
        `  ${activeOrg.name.toUpperCase()}`,
        `  ${activeOrg.legalName}`,
        `  ИНН: ${activeOrg.inn}`,
        '====================================',
        `Фискальный чек: #${order.id}`,
        `Стол: #${order.tableId}`,
        '',
        'Позиции:',
        ...order.items.map(i => `- ${i}`),
        '',
        `ИТОГО К ОПЛАТЕ: ${Number(order.total).toLocaleString('ru-RU')} ₽`,
        `Налоговая ставка: ${activeOrg.taxRate}%`,
        '====================================',
        '  Спасибо за посещение!'
      ].join('\n');
      receiptModal.classList.add('active');
      return;
    }

    const delBtn = e.target.closest('[data-action="delete-order"]');
    if (delBtn) {
      orders = orders.filter(o => o.id !== Number(delBtn.dataset.id));
      saveData();
      renderOrders();
      renderKDS();
    }
  });

  clearCompletedBtn.addEventListener('click', () => {
    orders = orders.filter(o => o.status !== 'Оплачен');
    saveData();
    renderOrders();
  });

  document.querySelectorAll('[data-order-filter]').forEach(btn => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('[data-order-filter]').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      currentOrderFilter = btn.dataset.orderFilter;
      renderOrders();
    });
  });

  document.getElementById('reset-revenue-btn').addEventListener('click', () => {
    if (confirm(`Закрыть смену для ${activeOrg.name}? Выручка смены перейдет в базовый оборот.`)) {
      activeOrg.baseMonthlyRevenue = (activeOrg.baseMonthlyRevenue || 1800000) + shiftRevenue;
      localStorage.setItem('aura_organizations', JSON.stringify(organizations));
      shiftRevenue = 0;
      saveData();
      renderFinanceReport();
      showToast('Смена закрыта', 'info');
    }
  });

  // ================= 11. МЕНЮ =================
  const menuContainer = document.getElementById('menu-container');
  const dishModal = document.getElementById('dish-modal');
  const openMenuModalBtn = document.getElementById('open-menu-modal-btn');
  const closeDishModalBtn = document.getElementById('close-dish-modal');
  const dishForm = document.getElementById('dish-form');

  function renderMenu() {
    menuContainer.innerHTML = '';
    menuItems.forEach(item => {
      const card = document.createElement('div');
      card.className = 'menu-card';
      card.innerHTML = `
        <div>
          <span class="category">${escapeHtml(item.category)}</span>
          <h4>${escapeHtml(item.title)}</h4>
        </div>
        <div class="menu-card-bottom">
          <div class="price tabular">${Number(item.price).toLocaleString('ru-RU')} ₽</div>
          <button type="button" class="btn btn-xs btn-outline" data-action="delete-dish" data-id="${escapeHtml(item.id)}">Исключить</button>
        </div>
      `;
      menuContainer.appendChild(card);
    });
  }

  menuContainer.addEventListener('click', (e) => {
    const btn = e.target.closest('[data-action="delete-dish"]');
    if (!btn) return;
    if (confirm('Удалить позицию из меню?')) {
      menuItems = menuItems.filter(m => m.id !== Number(btn.dataset.id));
      saveData();
      renderMenu();
    }
  });

  openMenuModalBtn.addEventListener('click', () => dishModal.classList.add('active'));
  closeDishModalBtn.addEventListener('click', () => dishModal.classList.remove('active'));

  dishForm.addEventListener('submit', (e) => {
    e.preventDefault();
    menuItems.push({
      id: Date.now(),
      title: document.getElementById('dish-name').value.trim(),
      category: document.getElementById('dish-category').value,
      price: Number(document.getElementById('dish-price').value)
    });
    saveData();
    renderMenu();
    dishModal.classList.remove('active');
    dishForm.reset();
    showToast('Блюдо добавлено в меню', 'success');
  });

  // ================= 12. МОДАЛКА ЗАКАЗА =================
  const orderModal = document.getElementById('order-modal');
  const openOrderModalBtn = document.getElementById('open-order-modal-btn');
  const closeOrderModalBtn = document.getElementById('close-order-modal');
  const cancelOrderModalBtn = document.getElementById('cancel-order-modal');
  const tableSelect = document.getElementById('order-table-select');
  const dishSelection = document.getElementById('order-dish-selection');
  const summaryPrice = document.getElementById('order-summary-price');
  const orderForm = document.getElementById('order-form');

  dishSelection.addEventListener('change', () => {
    let sum = 0;
    dishSelection.querySelectorAll('input:checked').forEach(c => {
      sum += Number(c.dataset.price) || 0;
    });
    summaryPrice.textContent = `${sum.toLocaleString('ru-RU')} ₽`;
  });

  function populateTableSelects() {
    tableSelect.innerHTML = '';
    bookingTableSelect.innerHTML = '';
    const tablesOnly = elements.filter(el => el.isTable);

    tablesOnly.forEach(t => {
      const statusLabel = t.status === 'free' ? 'Свободен' : t.status === 'busy' ? 'Занят' : 'Бронь';
      const opt = document.createElement('option');
      opt.value = String(t.id);
      opt.textContent = `${t.label} (${t.seats} мест) — ${statusLabel}`;
      tableSelect.appendChild(opt);

      const bOpt = document.createElement('option');
      bOpt.value = String(t.id);
      bOpt.textContent = `${t.label} (${t.seats} мест)`;
      bookingTableSelect.appendChild(bOpt);
    });
  }

  function populateDishSelection() {
    dishSelection.innerHTML = '';
    menuItems.forEach(item => {
      const row = document.createElement('div');
      row.className = 'dish-checkbox-item';
      row.innerHTML = `
        <label class="dish-label">
          <input type="checkbox" value="${escapeHtml(item.id)}" data-price="${escapeHtml(item.price)}" data-title="${escapeHtml(item.title)}">
          ${escapeHtml(item.title)}
        </label>
        <span class="dish-price">${Number(item.price).toLocaleString('ru-RU')} ₽</span>
      `;
      dishSelection.appendChild(row);
    });
  }

  openOrderModalBtn.addEventListener('click', () => {
    populateTableSelects();
    populateDishSelection();
    summaryPrice.textContent = '0 ₽';
    orderModal.classList.add('active');
  });

  closeOrderModalBtn.addEventListener('click', () => orderModal.classList.remove('active'));
  cancelOrderModalBtn.addEventListener('click', () => orderModal.classList.remove('active'));

  orderForm.addEventListener('submit', (e) => {
    e.preventDefault();
    const checked = Array.from(dishSelection.querySelectorAll('input:checked'));
    if (checked.length === 0) {
      showToast('Выберите хотя бы одно блюдо', 'error');
      return;
    }

    const dishes = checked.map(c => c.dataset.title);
    const total = checked.reduce((acc, c) => acc + (Number(c.dataset.price) || 0), 0);
    const tableId = Number(tableSelect.value);

    orders.push({
      id: getNextOrderId(orders),
      tableId,
      items: dishes,
      total,
      status: 'Готовится',
      createdAt: Date.now()
    });

    const table = elements.find(el => el.isTable && el.id === tableId);
    if (table) table.status = 'busy';

    saveData();
    renderOrders();
    renderFloorplan();
    renderKDS();
    orderModal.classList.remove('active');
    orderForm.reset();
    showToast('Заказ отправлен на кухню', 'success');
  });

  // ================= 13. МОДАЛКА ОБЪЕКТА ЗАЛА =================
  const elementModal = document.getElementById('element-modal');
  const openAddElementBtn = document.getElementById('open-add-element-modal');
  const closeElementModalBtn = document.getElementById('close-element-modal');
  const elementForm = document.getElementById('element-form');
  const elementTypeSelect = document.getElementById('element-type');
  const seatsGroup = document.getElementById('seats-group');

  openAddElementBtn.addEventListener('click', () => elementModal.classList.add('active'));
  closeElementModalBtn.addEventListener('click', () => elementModal.classList.remove('active'));

  elementTypeSelect.addEventListener('change', () => {
    seatsGroup.classList.toggle('hidden', !elementTypeSelect.value.startsWith('table'));
  });

  elementForm.addEventListener('submit', (e) => {
    e.preventDefault();
    const type = elementTypeSelect.value;
    const isTable = type.startsWith('table');
    const seats = Number(document.getElementById('element-seats').value);
    let label = document.getElementById('element-label').value.trim();

    let nextId = Date.now();
    if (isTable) {
      const tableIds = elements.filter(el => el.isTable && typeof el.id === 'number').map(t => t.id);
      nextId = tableIds.length > 0 ? Math.max(...tableIds) + 1 : 1;
      if (!label) label = `Стол ${nextId}`;
    } else if (!label) {
      label = type.toUpperCase();
    }

    let w = 120, h = 90, shape = 'rect';
    if (type === 'table-round') { w = 96; h = 96; shape = 'round'; }
    if (type === 'bar') { w = 260; h = 68; }
    if (type === 'stage') { w = 220; h = 76; }
    if (type === 'entry') { w = 190; h = 58; }

    elements.push({
      id: isTable ? nextId : `arch-${nextId}`,
      type,
      label,
      seats: isTable ? seats : undefined,
      status: isTable ? 'free' : undefined,
      shape,
      x: 80,
      y: 80,
      w,
      h,
      isTable
    });

    saveData();
    renderFloorplan();
    populateTableSelects();
    elementModal.classList.remove('active');
    elementForm.reset();
    seatsGroup.classList.remove('hidden');
  });

  // ================= 14. СИСТЕМА, БЭКАПЫ, HEALTH И SERVICE WORKER =================
  document.getElementById('export-backup-btn').addEventListener('click', () => {
    if (!activeOrg) return;
    const payload = {
      schemaVersion: 3,
      exportedAt: new Date().toISOString(),
      orgId: activeOrg.id,
      orgName: activeOrg.name,
      elements,
      menuItems,
      inventory,
      bookings,
      expenses,
      orders,
      shiftRevenue
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aura-backup-${activeOrg.id}-${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    showToast('Резервная копия JSON сохранена', 'success');
  });

  const importBackupInput = document.getElementById('import-backup-input');
  document.getElementById('import-backup-btn').addEventListener('click', () => {
    importBackupInput.value = '';
    importBackupInput.click();
  });

  importBackupInput.addEventListener('change', (e) => {
    const file = e.target.files && e.target.files[0];
    if (!file) return;
    if (file.size > 2 * 1024 * 1024) {
      showToast('Файл превышает лимит 2 МБ', 'error');
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      try {
        const parsed = JSON.parse(String(reader.result));
        const res = validateBackupPayload(parsed);
        if (!res.ok) {
          showToast(res.error, 'error');
          return;
        }
        elements = res.data.elements;
        menuItems = res.data.menuItems;
        inventory = res.data.inventory;
        bookings = res.data.bookings;
        expenses = res.data.expenses;
        orders = res.data.orders;
        shiftRevenue = res.data.shiftRevenue;
        saveData();
        renderFloorplan();
        renderOrders();
        renderMenu();
        renderKDS();
        renderInventory();
        renderBookings();
        renderFinanceReport();
        showToast('Данные восстановлены из резервной копии', 'success');
      } catch (err) {
        showToast('Ошибка чтения JSON файла', 'error');
      }
    };
    reader.readAsText(file);
  });

  function registerServiceWorker() {
    if (!('serviceWorker' in navigator)) return;
    if (window.location.protocol !== 'https:' && window.location.protocol !== 'http:') return;

    const isLocal = window.location.hostname === '127.0.0.1' || window.location.hostname === 'localhost';
    if (isLocal && 'caches' in window) {
      caches.keys().then(keys => keys.filter(k => !k.includes('v3.1.0')).forEach(k => caches.delete(k)));
    }
    navigator.serviceWorker.register('./sw.js?v=3.1.0', { updateViaCache: 'none' })
      .then((reg) => {
        if (reg.update) reg.update();
      })
      .catch(() => {});
  }

  // ================= ЗАПУСК =================
  migratePlaintextPins().finally(() => {
    initAuth();
    registerServiceWorker();
  });
})();
