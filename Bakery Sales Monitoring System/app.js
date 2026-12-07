"use strict";

/* =========================================================
   SECTION 21: APPLICATION SETTINGS AND SHARED VARIABLES
   ========================================================= */
let currentPage = "dashboard";
let cart = [];
let editingProductId = null;
let toastTimer = null;
let currentUser = null;
let authMode = "login";
let reportRange = "day";
let csrfToken = "";
let needsOwnerSetup = false;

const $ = id => document.getElementById(id);

const money = value => new Intl.NumberFormat("en-PH", {
  style:"currency",
  currency:"PHP"
}).format(Number(value) || 0);

const escapeHTML = value => String(value ?? "").replace(/[&<>"']/g, char => ({
  "&":"&amp;",
  "<":"&lt;",
  ">":"&gt;",
  '"':"&quot;",
  "'":"&#39;"
})[char]);

const localDate = date => {
  const d = date instanceof Date ? date : new Date(date);
  return `${d.getFullYear()}-${String(d.getMonth()+1).padStart(2,"0")}-${String(d.getDate()).padStart(2,"0")}`;
};

const dateTime = value => new Date(value).toLocaleString();
const today = () => localDate(new Date());

/* =========================================================
   SERVER API
   ========================================================= */
async function apiRequest(path,options={}) {
  const method = (options.method||"GET").toUpperCase();
  const headers = {...(options.headers||{}),Accept:"application/json"};
  let body = options.body;

  if (!["GET","HEAD"].includes(method)) {
    if (!csrfToken) throw new Error("Security token is missing. Refresh the page and try again.");
    headers["X-CSRF-Token"] = csrfToken;
  }
  if (body !== undefined && typeof body!=="string") {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(body);
  }

  let response;
  try {
    response = await fetch(path,{
      ...options,
      method,
      headers,
      body,
      credentials:"same-origin",
      cache:"no-store"
    });
  } catch(error) {
    throw new Error("Could not reach the bakery server. Start it with python server.py and try again.");
  }

  let result;
  try {
    result = await response.json();
  } catch(error) {
    throw new Error("The bakery server returned an invalid response.");
  }
  if (result.csrfToken) csrfToken = result.csrfToken;

  if (!response.ok) {
    if (response.status===401 && currentUser && path!=="/api/logout") {
      currentUser = null;
      document.querySelector(".app").classList.add("hidden");
      $("auth-root").classList.remove("hidden");
      renderAuth("Your session expired. Please sign in again.");
    }
    throw new Error(result.error||"The server could not complete the request.");
  }
  return result;
}

function setAuthMessage(message) {
  const element = $("auth-message");
  if (element) element.textContent = message;
}

function passwordField(id,label,name,autocomplete,minLength=0) {
  const minimum = minLength ? `minlength="${minLength}"` : "";
  return `
    <div class="field">
      <label for="${id}">${label}</label>
      <div class="password-control">
        <input id="${id}" name="${name}" type="password"
          autocomplete="${autocomplete}" required ${minimum} maxlength="128">
        <button class="password-toggle" type="button"
          data-toggle-password="${id}" aria-controls="${id}"
          aria-label="Show password" aria-pressed="false">
          <svg data-eye-open viewBox="0 0 24 24" fill="none" stroke="currentColor"
            stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
            <path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12Z"/>
            <circle cx="12" cy="12" r="3"/>
          </svg>
          <svg data-eye-closed class="hidden" viewBox="0 0 24 24" fill="none"
            stroke="currentColor" stroke-width="1.8" stroke-linecap="round"
            stroke-linejoin="round">
            <path d="m3 3 18 18"/>
            <path d="M10.6 10.6a2 2 0 0 0 2.8 2.8"/>
            <path d="M9.9 5.2A11 11 0 0 1 12 5c6.5 0 10 7 10 7a14.8 14.8 0 0 1-3.1 3.8"/>
            <path d="M6.2 6.2C3.5 8 2 12 2 12s3.5 7 10 7c1.3 0 2.5-.3 3.5-.8"/>
          </svg>
        </button>
      </div>
    </div>`;
}

function renderAuth(message="") {
  const root = $("auth-root");

  if (needsOwnerSetup) {
    root.innerHTML = `
      <section class="auth-card" aria-labelledby="auth-heading">
        <div class="auth-brand">
          <div class="brand-icon" aria-hidden="true">🥐</div>
          <h1 id="auth-heading">Set up your bakery</h1>
          <p>Create the first owner/admin account to get started.</p>
        </div>
        <form id="owner-setup-form" class="auth-form">
          ${passwordField("owner-setup-token","One-time server setup token","setupToken","off")}
          <div class="field"><label for="owner-username">Owner username</label><input id="owner-username" name="username" autocomplete="username" required minlength="3" maxlength="32"></div>
          ${passwordField("owner-password","Password","password","new-password",12)}
          ${passwordField("owner-confirm","Confirm password","confirm","new-password",12)}
          <div id="auth-message" class="auth-message" role="alert">${escapeHTML(message)}</div>
          <button class="btn primary" type="submit">Create owner account</button>
        </form>
        <div class="notice auth-notice">Read the one-time token from <code>setup-token.txt</code> beside the server database. It is removed after setup. Enable HTTPS for network access.</div>
      </section>`;
    $("owner-setup-form").onsubmit = setupOwner;
    wirePasswordToggles();
    return;
  }

  root.innerHTML = `
    <section class="auth-card" aria-labelledby="auth-heading">
      <div class="auth-brand">
        <div class="brand-icon" aria-hidden="true">🥐</div>
        <h1 id="auth-heading">Crumb & Co.</h1>
        <p>Bakery Sales Monitoring System</p>
      </div>
      <div class="auth-tabs" role="group" aria-label="Account options">
        <button class="btn ${authMode==="login"?"primary":""}" id="auth-login-tab" type="button">Log in</button>
        <button class="btn ${authMode==="register"?"primary":""}" id="auth-register-tab" type="button">Register</button>
      </div>
      ${authMode==="login" ? `
        <form id="login-form" class="auth-form">
          <div class="field"><label for="login-username">Username</label><input id="login-username" name="username" autocomplete="username" required></div>
          ${passwordField("login-password","Password","password","current-password")}
          <div id="auth-message" class="auth-message" role="alert">${escapeHTML(message)}</div>
          <button class="btn primary" type="submit">Log in to dashboard</button>
        </form>` : `
        <form id="register-form" class="auth-form">
          <div class="field"><label for="register-username">Username</label><input id="register-username" name="username" autocomplete="username" required minlength="3" maxlength="32"></div>
          <div class="field"><label for="register-role">Register as</label><select id="register-role" name="role"><option value="staff">Staff</option><option value="admin">Admin (requires approval)</option></select></div>
          ${passwordField("register-password","Password","password","new-password",12)}
          ${passwordField("register-confirm","Confirm password","confirm","new-password",12)}
          <div id="auth-message" class="auth-message" role="alert">${escapeHTML(message)}</div>
          <button class="btn primary" type="submit">Create account</button>
        </form>`}
      <div class="notice auth-notice">All new accounts need approval from an approved admin before they can log in.</div>
    </section>`;

  $("auth-login-tab").onclick = ()=>{ authMode="login";renderAuth(); };
  $("auth-register-tab").onclick = ()=>{ authMode="register";renderAuth(); };
  const loginForm = $("login-form");
  const registerForm = $("register-form");
  if (loginForm) loginForm.onsubmit = login;
  if (registerForm) registerForm.onsubmit = registerAccount;
  wirePasswordToggles();
}

function wirePasswordToggles() {
  document.querySelectorAll("[data-toggle-password]").forEach(button=>{
    const input = $(button.dataset.togglePassword);
    button.onclick = ()=>{
      const showing = input.type==="password";
      input.type = showing ? "text" : "password";
      button.setAttribute("aria-label",showing?"Hide password":"Show password");
      button.setAttribute("aria-pressed",String(showing));
      button.querySelector("[data-eye-open]").classList.toggle("hidden",showing);
      button.querySelector("[data-eye-closed]").classList.toggle("hidden",!showing);
    };
  });
}

function validUsername(username) {
  return /^[a-zA-Z0-9._-]{3,32}$/.test(username);
}

async function setupOwner(event) {
  event.preventDefault();
  const form = event.currentTarget;
  const setupToken = form.elements.setupToken.value.trim();
  const username = form.elements.username.value.trim();
  const password = form.elements.password.value;
  const confirmPassword = form.elements.confirm.value;
  if (!validUsername(username)) {
    setAuthMessage("Use 3–32 letters, numbers, periods, underscores, or hyphens for the username.");
    return;
  }
  if (!setupToken) {
    setAuthMessage("Enter the one-time setup token from the server.");
    return;
  }
  if (password.length<12 || password.length>128) {
    setAuthMessage("Use a password between 12 and 128 characters.");
    return;
  }
  if (password!==confirmPassword) {
    setAuthMessage("The passwords do not match.");
    return;
  }
  try {
    const result = await apiRequest("/api/setup",{
      method:"POST",
      body:{setupToken,username,password}
    });
    needsOwnerSetup=false;
    enterDashboard(result.user);
  } catch(error) {
    setAuthMessage(error.message || "The owner account could not be created.");
  }
}

async function registerAccount(event) {
  event.preventDefault();
  const form = event.currentTarget;
  const username = form.elements.username.value.trim();
  const password = form.elements.password.value;
  const confirmPassword = form.elements.confirm.value;
  const role = form.elements.role.value;
  if (!["staff","admin"].includes(role)) {
    setAuthMessage("Choose a valid account role.");
    return;
  }
  if (!validUsername(username)) {
    setAuthMessage("Use 3–32 letters, numbers, periods, underscores, or hyphens for the username.");
    return;
  }
  if (password.length<12 || password.length>128) {
    setAuthMessage("Use a password between 12 and 128 characters.");
    return;
  }
  if (password!==confirmPassword) {
    setAuthMessage("The passwords do not match.");
    return;
  }
  try {
    const result = await apiRequest("/api/register",{
      method:"POST",
      body:{username,password,role}
    });
    authMode="login";
    renderAuth("Registration submitted. You can log in after an approved admin accepts your request.");
  } catch(error) {
    setAuthMessage(error.message || "The account could not be registered.");
  }
}

async function login(event) {
  event.preventDefault();
  const form = event.currentTarget;
  const username = form.elements.username.value.trim();
  const password = form.elements.password.value;
  try {
    const result = await apiRequest("/api/login",{
      method:"POST",
      body:{username,password}
    });
    enterDashboard(result.user);
  } catch(error) {
    setAuthMessage(error.message || "Sign-in failed.");
  }
}

function enterDashboard(account) {
  currentUser = account;
  needsOwnerSetup=false;
  $("auth-root").classList.add("hidden");
  document.querySelector(".app").classList.remove("hidden");
  $("current-user-label").textContent = `${account.username} · ${account.role}`;
  $("user-approvals-nav").classList.toggle("hidden",account.role!=="admin");
  $("backup-choose").classList.toggle("hidden",account.role!=="admin");
  $("legacy-import").classList.toggle("hidden",account.role!=="admin");
  goTo("dashboard");
}

async function signOut() {
  let failure = null;
  try {
    await apiRequest("/api/logout",{method:"POST",body:{}});
  } catch(error) {
    failure = error;
  }
  currentUser = null;
  $("modal-root").innerHTML = "";
  document.querySelector(".app").classList.add("hidden");
  $("auth-root").classList.remove("hidden");
  authMode="login";
  renderAuth(failure
    ? "This tab is signed out, but the server could not confirm session revocation."
    : "");
  if (failure) showError(failure);
}

/* =========================================================
   SERVER-BACKED PRODUCT AND SALES OPERATIONS
   The server owns validation, access checks, and transactions.
   ========================================================= */
async function allRecords(storeName) {
  if (!["products","sales"].includes(storeName)) {
    throw new Error("Unknown server record type.");
  }
  const result = await apiRequest(`/api/${storeName}`);
  return result.records;
}

async function saveProduct(product) {
  const editing = Number.isSafeInteger(product.id);
  const result = await apiRequest(
    editing ? `/api/products/${product.id}` : "/api/products",
    {method:editing?"PUT":"POST",body:product}
  );
  return result.product;
}

async function deleteProduct(id) {
  await apiRequest(`/api/products/${Number(id)}`,{method:"DELETE"});
}

async function recordSale(lines) {
  const result = await apiRequest("/api/sales",{method:"POST",body:{lines}});
  return result.sale;
}

async function replaceAllRecords(products,sales) {
  await apiRequest("/api/backup",{
    method:"PUT",
    body:{products,sales}
  });
}

/* =========================================================
   SECTION 27: NOTIFICATIONS AND EMPTY TABLE STATES
   ========================================================= */
function toast(message) {
  $("toast-root").innerHTML =
    `<div class="toast" role="status">${escapeHTML(message)}</div>`;

  if (toastTimer) clearTimeout(toastTimer);

  toastTimer = setTimeout(() => {
    $("toast-root").innerHTML = "";
    toastTimer = null;
  },3000);
}

function emptyState(title,message) {
  return `
    <div class="empty">
      <div class="empty-icon">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor"
          stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round">
          <path d="M4 8h16l-1 13H5L4 8Z"/>
          <path d="M8 8a4 4 0 0 1 8 0"/>
        </svg>
      </div>
      <strong>${escapeHTML(title)}</strong>
      ${escapeHTML(message)}
    </div>`;
}

function tableOrEmpty(headers,rows,emptyTitle,emptyMessage) {
  if (!rows.length) return emptyState(emptyTitle,emptyMessage);

  return `
    <div class="table-wrap">
      <table>
        <thead><tr>${headers.map(h=>`<th>${h}</th>`).join("")}</tr></thead>
        <tbody>${rows.join("")}</tbody>
      </table>
    </div>`;
}

/* =========================================================
   SECTION 28: PAGE NAVIGATION
   Controls sidebar navigation and dashboard shortcuts.
   ========================================================= */
function goTo(page) {
  if (!$("page-"+page)) return;
  if (!currentUser || (page==="user-approvals" && currentUser.role!=="admin")) return;

  currentPage = page;

  document.querySelectorAll(".page").forEach(el => el.classList.add("hidden"));
  $("page-"+page).classList.remove("hidden");

  document.querySelectorAll(".nav button").forEach(btn => {
    btn.classList.toggle("active",btn.dataset.page===page);
  });

  const titles = {
    dashboard:["Dashboard","Your bakery, at a glance."],
    products:["Products","Manage product names, prices, and stock."],
    inventory:["Inventory","Monitor your available stock."],
    sales:["Sales","View and record actual transactions."],
    reports:["Reports","Summaries calculated from saved sales."],
    "user-approvals":["User Approvals","Review admin registration requests."],
    backup:["Backup & Restore","Protect your locally stored records."]
  };

  $("page-title").textContent = titles[page][0];
  $("page-subtitle").textContent = titles[page][1];

  refreshPage().catch(showError);
}

/* =========================================================
   SECTION 29: REFRESH DASHBOARD AND ALL PAGE DATA
   Updates the displayed data from the saved database.
   ========================================================= */
async function refreshPage() {
  const [products,sales] = await Promise.all([
    allRecords("products"),
    allRecords("sales")
  ]);

  const sortedSales = [...sales].sort((a,b)=>
    b.timestamp.localeCompare(a.timestamp)
  );

  const todays = sales.filter(s=>localDate(s.timestamp)===today());
  const monthKey = today().slice(0,7);

  $("stat-today").textContent = money(todays.reduce((sum,s)=>sum+s.total,0));
  $("stat-transactions").textContent = todays.length;
  $("stat-products").textContent = products.length;
  $("stat-low").textContent = products.filter(p=>p.stock<=5).length;

  // Dashboard recent sales table
  $("dashboard-sales").innerHTML = tableOrEmpty(
    ["Receipt","Date & time","Items","Total"],
    sortedSales.slice(0,5).map(s=>`
      <tr>
        <td class="muted">${escapeHTML(s.receipt)}</td>
        <td>${escapeHTML(dateTime(s.timestamp))}</td>
        <td>${s.units}</td>
        <td><b>${money(s.total)}</b></td>
      </tr>`),
    "No sales recorded yet",
    "Record your first sale when you have added products."
  );

  // Dashboard low-stock summary
  const low = products.filter(p=>p.stock<=5)
    .sort((a,b)=>a.stock-b.stock).slice(0,6);

  $("dashboard-stock").innerHTML = low.length
    ? low.map(p=>`
      <div class="stock-summary-row">
        <div>
          <b class="stock-summary-name">${escapeHTML(p.name)}</b>
          <div class="muted stock-summary-category">${escapeHTML(p.category||"Uncategorized")}</div>
        </div>
        <span class="tag ${p.stock===0?"low":""}">
          ${p.stock===0?"Out of stock":p.stock+" left"}
        </span>
      </div>`).join("")
    : emptyState("Stock looks good","No products are at or below five items.");

  renderProducts(products);
  renderInventory(products);
  renderSales(sortedSales);
  renderReports(sales);
  await renderPendingUsers();

  $("storage-status").textContent =
    `Server database connected. ${products.length} product(s) and ${sales.length} sale(s) are saved.`;
}

/* =========================================================
   SECTION 30: PRODUCT TABLE AND SEARCH
   ========================================================= */
function renderProducts(products) {
  const query = $("product-search").value.trim().toLowerCase();
  const filter = $("product-filter").value;

  const filtered = products
    .filter(p=>(p.name+" "+(p.category||"")).toLowerCase().includes(query))
    .filter(p=>
      filter==="all" ||
      (filter==="low" && p.stock>0 && p.stock<=5) ||
      (filter==="out" && p.stock===0)
    );

  $("products-table").innerHTML = tableOrEmpty(
    ["Product","Category","Price","Stock","Actions"],
    filtered.map(p=>`
      <tr>
        <td><b>${escapeHTML(p.name)}</b></td>
        <td>${escapeHTML(p.category||"—")}</td>
        <td>${money(p.price)}</td>
        <td><span class="tag ${p.stock<=5?"low":""}">${p.stock}</span></td>
        <td>
          <div class="actions">
            <button class="btn small" data-edit="${p.id}">Edit</button>
            <button class="btn small danger" data-delete="${p.id}">Delete</button>
          </div>
        </td>
      </tr>`),
    "No products yet",
    "Select Add Product to enter your real bakery products."
  );
}

/* =========================================================
   SECTION 31: INVENTORY TABLE AND SEARCH
   ========================================================= */
function renderInventory(products) {
  const query = $("inventory-search").value.trim().toLowerCase();

  const filtered = products.filter(p=>
    (p.name+" "+(p.category||"")).toLowerCase().includes(query)
  );

  $("inventory-table").innerHTML = tableOrEmpty(
    ["Product","Category","Unit price","Available stock","Stock status"],
    filtered.map(p=>`
      <tr>
        <td><b>${escapeHTML(p.name)}</b></td>
        <td>${escapeHTML(p.category||"—")}</td>
        <td>${money(p.price)}</td>
        <td>${p.stock}</td>
        <td>
          <span class="tag ${p.stock<=5?"low":""}">
            ${p.stock===0?"Out of stock":p.stock<=5?"Low stock":"In stock"}
          </span>
        </td>
      </tr>`),
    "No inventory yet",
    "Add products with their starting stock quantities."
  );
}

/* =========================================================
   SECTION 32: SALES HISTORY TABLE AND FILTERS
   ========================================================= */
function renderSales(sales) {
  const query = $("sales-search").value.trim().toLowerCase();
  const date = $("sales-date").value;

  const filtered = sales
    .filter(s=>(s.receipt+" "+s.lines.map(l=>l.name).join(" ")).toLowerCase().includes(query))
    .filter(s=>!date || localDate(s.timestamp)===date);

  $("sales-table").innerHTML = tableOrEmpty(
    ["Receipt","Date & time","Items","Products","Total"],
    filtered.map(s=>`
      <tr>
        <td class="receipt">${escapeHTML(s.receipt)}</td>
        <td>${escapeHTML(dateTime(s.timestamp))}</td>
        <td>${s.units}</td>
        <td>${escapeHTML(s.lines.map(l=>l.name+" × "+l.quantity).join(", "))}</td>
        <td><b>${money(s.total)}</b></td>
      </tr>`),
    "No transactions found",
    "Recorded sales will appear here."
  );
}

/* =========================================================
   SECTION 33: REPORT CALCULATIONS
   Calculates summaries and charts for the selected period.
   ========================================================= */
function renderReports(sales) {
  const todaySales = sales.filter(s=>localDate(s.timestamp)===today());

  const monthSales = sales.filter(s=>
    localDate(s.timestamp).slice(0,7)===today().slice(0,7)
  );

  $("report-today").textContent =
    money(todaySales.reduce((n,s)=>n+s.total,0));

  $("report-month").textContent =
    money(monthSales.reduce((n,s)=>n+s.total,0));

  $("report-all").textContent =
    money(sales.reduce((n,s)=>n+s.total,0));

  $("report-units").textContent =
    sales.reduce((n,s)=>n+s.units,0);

  renderSalesChart(sales);

  const byDay = new Map();

  for (const s of sales) {
    const day = localDate(s.timestamp);

    if (!byDay.has(day)) {
      byDay.set(day,{count:0,total:0,units:0});
    }

    const item = byDay.get(day);
    item.count++;
    item.total += s.total;
    item.units += s.units;
  }

  const rows = [...byDay.entries()]
    .sort((a,b)=>b[0].localeCompare(a[0]))
    .map(([day,v])=>`
      <tr>
        <td>${escapeHTML(day)}</td>
        <td>${v.count}</td>
        <td>${v.units}</td>
        <td><b>${money(v.total)}</b></td>
      </tr>`);

  $("report-table").innerHTML = tableOrEmpty(
    ["Date","Transactions","Units sold","Revenue"],
    rows,
    "No report data yet",
    "Reports will be calculated after you record sales."
  );
}

function dateOffset(date,days) {
  const result = new Date(date.getFullYear(),date.getMonth(),date.getDate());
  result.setDate(result.getDate()+days);
  return result;
}

function renderSalesChart(sales) {
  const now = new Date();
  const buckets = [];
  let title = "";
  let periodLabel = "";

  if (reportRange==="day") {
    const key = today();
    title = "Revenue by hour · Today";
    periodLabel = `for ${key}`;
    for (let hour=0;hour<24;hour++) {
      buckets.push({
        key:`${key}T${String(hour).padStart(2,"0")}`,
        label:hour%3===0 ? new Date(2000,0,1,hour).toLocaleTimeString("en-PH",{hour:"numeric"}) : ""
      });
    }
  } else if (reportRange==="week") {
    title = "Revenue by day · Last 7 days";
    periodLabel = "for the last 7 days";
    for (let offset=6;offset>=0;offset--) {
      const date = dateOffset(now,-offset);
      buckets.push({
        key:localDate(date),
        label:date.toLocaleDateString("en-PH",{weekday:"short"})
      });
    }
  } else if (reportRange==="month") {
    title = "Revenue by day · This month";
    periodLabel = `for ${now.toLocaleDateString("en-PH",{month:"long",year:"numeric"})}`;
    const count = new Date(now.getFullYear(),now.getMonth()+1,0).getDate();
    for (let day=1;day<=count;day++) {
      const date = new Date(now.getFullYear(),now.getMonth(),day);
      buckets.push({key:localDate(date),label:day%5===1||day===count ? String(day) : ""});
    }
  } else {
    title = "Revenue by month · This year";
    periodLabel = `for ${now.getFullYear()}`;
    for (let month=0;month<12;month++) {
      const date = new Date(now.getFullYear(),month,1);
      buckets.push({
        key:`${now.getFullYear()}-${String(month+1).padStart(2,"0")}`,
        label:date.toLocaleDateString("en-PH",{month:"short"})
      });
    }
  }

  $("report-chart-title").textContent = title;
  document.querySelectorAll("[data-report-range]").forEach(button=>{
    const selected = button.dataset.reportRange===reportRange;
    button.classList.toggle("active",selected);
    button.setAttribute("aria-pressed",String(selected));
  });

  const totals = new Map(buckets.map(bucket=>[bucket.key,0]));
  for (const sale of sales) {
    const date = new Date(sale.timestamp);
    const key = reportRange==="day"
      ? `${localDate(date)}T${String(date.getHours()).padStart(2,"0")}`
      : reportRange==="year"
        ? localDate(date).slice(0,7)
        : localDate(date);
    if (totals.has(key)) totals.set(key,totals.get(key)+sale.total);
  }

  const values = buckets.map(bucket=>totals.get(bucket.key)||0);
  const max = Math.max(1,...values);
  const width = 900;
  const height = 300;
  const left = 62;
  const top = 18;
  const plotWidth = 812;
  const plotHeight = 210;
  const baseline = top+plotHeight;
  const slot = plotWidth/buckets.length;
  const barWidth = Math.max(3,Math.min(34,slot*.68));
  const grid = [0,.25,.5,.75,1].map(fraction=>{
    const y = baseline-plotHeight*fraction;
    return `<line class="chart-grid" x1="${left}" y1="${y}" x2="${left+plotWidth}" y2="${y}"/><text class="chart-axis" x="${left-8}" y="${y+4}" text-anchor="end">${escapeHTML(Math.round(max*fraction).toLocaleString("en-PH"))}</text>`;
  }).join("");
  const bars = buckets.map((bucket,index)=>{
    const value = values[index];
    const barHeight = value ? Math.max(1,value/max*plotHeight) : 0;
    const x = left+index*slot+(slot-barWidth)/2;
    const y = baseline-barHeight;
    const labelX = left+index*slot+slot/2;
    const label = bucket.label
      ? `<text class="chart-label" x="${labelX}" y="${baseline+20}" text-anchor="middle">${escapeHTML(bucket.label)}</text>`
      : "";
    return `<g><title>${escapeHTML(bucket.key)}: ${escapeHTML(money(value))}</title><rect class="chart-bar" x="${x}" y="${y}" width="${barWidth}" height="${barHeight}" rx="3"/></g>${label}`;
  }).join("");

  $("report-chart").innerHTML = `
    <svg class="sales-chart" viewBox="0 0 ${width} ${height}" role="img"
      aria-label="${escapeHTML(title)} ${escapeHTML(periodLabel)}">
      ${grid}
      <text class="chart-axis" x="${left}" y="286">PHP revenue (${escapeHTML(periodLabel)})</text>
      ${bars}
    </svg>`;
}

async function renderPendingUsers() {
  if (!currentUser || currentUser.role!=="admin") return;
  const {requests} = await apiRequest("/api/admin/requests");
  $("pending-users").innerHTML = tableOrEmpty(
    ["Username","Role","Requested","Actions"],
    requests.map(account=>`
      <tr>
        <td>${escapeHTML(account.username)}</td>
        <td>${escapeHTML(account.role)}</td>
        <td>${escapeHTML(new Date(account.createdAt).toLocaleString())}</td>
        <td class="actions">
          <button class="btn small primary" data-approve-user="${escapeHTML(account.id)}">Approve</button>
          <button class="btn small danger" data-reject-user="${escapeHTML(account.id)}">Reject</button>
        </td>
      </tr>`),
    "No pending account requests",
    "New staff and admin registrations will appear here."
  );
}

async function updateAdminRequest(event) {
  const approve = event.target.closest("[data-approve-user]");
  const reject = event.target.closest("[data-reject-user]");
  const button = approve || reject;
  if (!button || !currentUser || currentUser.role!=="admin") return;
  try {
    const id = approve ? approve.dataset.approveUser : reject.dataset.rejectUser;
    await apiRequest(`/api/admin/requests/${encodeURIComponent(id)}/${approve?"approve":"reject"}`,{
      method:"POST",
      body:{}
    });
    await renderPendingUsers();
    toast(approve ? "Account approved." : "Account request rejected.");
  } catch(error) {
    showError(error);
  }
}

/* =========================================================
   SECTION 34: ERROR HANDLING
   ========================================================= */
function showError(error) {
  console.error(error);
  toast(error && error.message ? error.message : "Something went wrong. Please try again.");
}

/* =========================================================
   SECTION 35: MODAL OPEN/CLOSE FUNCTIONS
   Product and sales forms use this shared modal.
   ========================================================= */
function openModal(title,body) {
  $("modal-root").innerHTML = `
    <div class="modal-backdrop" id="modal-backdrop">
      <section class="modal" role="dialog" aria-modal="true" aria-labelledby="modal-heading">
        <div class="modal-title">
          <h2 id="modal-heading">${escapeHTML(title)}</h2>
          <button class="close-btn" id="modal-close" aria-label="Close">✕</button>
        </div>
        ${body}
      </section>
    </div>`;

  $("modal-close").onclick = closeModal;

  $("modal-backdrop").addEventListener("click",e=>{
    if (e.target.id==="modal-backdrop") closeModal();
  });

  document.addEventListener("keydown",modalEscape);
}

function modalEscape(e) {
  if (e.key==="Escape") closeModal();
}

function closeModal() {
  $("modal-root").innerHTML = "";
  document.removeEventListener("keydown",modalEscape);
}

/* =========================================================
   SECTION 36: PRODUCT FORM
   Used by Add Product, Edit Product, and dashboard shortcut.
   ========================================================= */
function productForm(product=null) {
  editingProductId = product?.id ?? null;

  openModal(product?"Edit Product":"Add Product",`
    <form id="product-form">
      <div class="form-grid">
        <div class="field product-category-field">
          <label for="p-name">Product name *</label>
          <input id="p-name" required maxlength="100"
            value="${escapeHTML(product?.name||"")}"
            placeholder="e.g. Pandesal">
        </div>

        <div class="field">
          <label for="p-category">Category</label>
          <input id="p-category" maxlength="60"
            value="${escapeHTML(product?.category||"")}"
            placeholder="Bread, cake, pastry...">
        </div>

        <div class="field">
          <label for="p-price">Selling price (₱) *</label>
          <input id="p-price" type="number" required min="0"
            max="100000000" step="0.01"
            value="${product?product.price:""}" placeholder="0.00">
        </div>

        <div class="field">
          <label for="p-stock">Starting / current stock *</label>
          <input id="p-stock" type="number" required min="0"
            max="10000000" step="1"
            value="${product?product.stock:""}" placeholder="0">
        </div>
      </div>

      <p class="muted product-stock-note">
        Enter the stock you actually have. Editing stock changes the current available quantity.
      </p>

      <div class="form-actions">
        <button type="button" class="btn" id="cancel-product">Cancel</button>
        <button class="btn primary" type="submit">Save Product</button>
      </div>
    </form>
  `);

  $("cancel-product").onclick = closeModal;

  $("product-form").onsubmit = async e=>{
    e.preventDefault();

    const name = $("p-name").value.trim();
    const category = $("p-category").value.trim();
    const price = Number($("p-price").value);
    const stock = Number($("p-stock").value);

    if (
      !name ||
      $("p-price").value.trim()==="" ||
      $("p-stock").value.trim()==="" ||
      !Number.isFinite(price) ||
      price<0 ||
      !Number.isSafeInteger(stock) ||
      stock<0
    ) {
      toast("Check the product details and try again.");
      return;
    }

    const submit = $("product-form").querySelector('[type="submit"]');
    submit.disabled = true;

    try {
      const products = await allRecords("products");

      if (products.some(p=>
        p.name.toLowerCase()===name.toLowerCase() &&
        p.id!==editingProductId
      )) {
        toast("A product with that name already exists.");
        submit.disabled = false;
        return;
      }

      await saveProduct({
        ...(product||{}),
        id:editingProductId || undefined,
        name,
        category,
        price:Math.round(price*100)/100,
        stock
      });

      closeModal();
      await refreshPage();
      toast("Product saved successfully.");
    } catch(err) {
      submit.disabled = false;
      showError(err);
    }
  };
}

/* =========================================================
   SECTION 37: DELETE PRODUCT
   Past sales are retained after deleting a product.
   ========================================================= */
async function removeProduct(id) {
  const products = await allRecords("products");
  const product = products.find(p=>p.id===Number(id));

  if (!product) return;

  if (!confirm(`Delete "${product.name}" from your product list? Past sales will be retained.`)) {
    return;
  }

  try {
    await deleteProduct(id);
    await refreshPage();
    toast("Product deleted.");
  } catch(err) {
    showError(err);
  }
}

/* =========================================================
   SECTION 38: NEW SALE FORM
   Select products, build a cart, and confirm a transaction.
   ========================================================= */
async function newSale() {
  const products = await allRecords("products");
  const available = products.filter(p=>p.stock>0);

  if (!available.length) {
    alert("There are no products with available stock. Add a product and its starting quantity first.");
    goTo("products");
    return;
  }

  cart = [];

  openModal("Record a Sale",`
    <form id="sale-form">
      <div class="field">
        <label for="sale-product">Select product</label>
        <select id="sale-product" required>
          <option value="">Choose a product...</option>
          ${available.map(p=>`
            <option value="${p.id}">
              ${escapeHTML(p.name)} — ${money(p.price)} (${p.stock} available)
            </option>`).join("")}
        </select>
      </div>

      <div class="form-grid sale-entry-grid">
        <div class="field">
          <label for="sale-qty">Quantity</label>
          <input id="sale-qty" type="number" min="1" step="1" value="1" required>
        </div>
        <button class="btn" type="button" id="cart-add">Add to sale</button>
      </div>

      <h3 class="sale-items-heading">Items in this sale</h3>
      <div id="cart-items"></div>

      <div class="total-row">
        <span>Total</span>
        <span id="cart-total">${money(0)}</span>
      </div>

      <p class="muted sale-stock-note">
        Stock will only be deducted when you confirm the sale.
      </p>

      <div class="form-actions">
        <button type="button" class="btn" id="sale-cancel">Cancel</button>
        <button type="submit" class="btn primary" id="sale-save">Confirm Sale</button>
      </div>
    </form>
  `);

  $("sale-cancel").onclick = closeModal;

  $("cart-add").onclick = ()=>{
    const id = Number($("sale-product").value);
    const qty = Number($("sale-qty").value);
    const product = available.find(p=>p.id===id);

    if (!product || !Number.isSafeInteger(qty) || qty<1) {
      toast("Choose a product and enter a whole-number quantity.");
      return;
    }

    const existing = cart.find(line=>line.productId===id);
    const newQty = qty+(existing?.quantity||0);

    if (newQty>product.stock) {
      toast(`Only ${product.stock} unit(s) of ${product.name} available.`);
      return;
    }

    if (existing) existing.quantity = newQty;
    else cart.push({productId:id,quantity:qty});

    renderCart(available);
  };

  $("sale-form").onsubmit = async e=>{
    e.preventDefault();

    if (!cart.length) {
      toast("Add at least one product first.");
      return;
    }

    const saveButton = $("sale-save");
    saveButton.disabled = true;

    try {
      const saved = await recordSale(cart);
      closeModal();
      await refreshPage();
      toast(`Sale saved: ${saved.receipt} · ${money(saved.total)}`);
      goTo("sales");
    } catch(err) {
      saveButton.disabled = false;
      showError(err);
    }
  };

  renderCart(available);
}

/* =========================================================
   SECTION 39: SALES CART
   ========================================================= */
function renderCart(products) {
  const root = $("cart-items");

  if (!cart.length) {
    root.innerHTML = emptyState("Your sale is empty","Choose a product above and add it.");
  } else {
    root.innerHTML = cart.map(line=>{
      const p = products.find(item=>item.id===line.productId);

      return `
        <div class="cart-row">
          <div>
            <b>${escapeHTML(p?.name||"Product")}</b>
            <div class="muted">${money(p?.price||0)} each</div>
          </div>
          <input type="number" min="1" max="${p?.stock||1}" step="1"
            value="${line.quantity}"
            aria-label="Quantity for ${escapeHTML(p?.name||"product")}"
            data-cart-qty="${line.productId}">
          <b>${money((p?.price||0)*line.quantity)}</b>
          <button type="button" class="btn small danger"
            data-cart-remove="${line.productId}" aria-label="Remove product">×</button>
        </div>`;
    }).join("");
  }

  $("cart-total").textContent = money(
    cart.reduce((sum,line)=>
      sum+(products.find(p=>p.id===line.productId)?.price||0)*line.quantity,0
    )
  );

  root.querySelectorAll("[data-cart-qty]").forEach(input=>{
    input.onchange = ()=>{
      const line = cart.find(item=>item.productId===Number(input.dataset.cartQty));
      const product = products.find(p=>p.id===line?.productId);
      const qty = Number(input.value);

      if (!line || !product || !Number.isSafeInteger(qty) || qty<1 || qty>product.stock) {
        toast("Enter a valid quantity within available stock.");
        renderCart(products);
        return;
      }

      line.quantity = qty;
      renderCart(products);
    };
  });

  root.querySelectorAll("[data-cart-remove]").forEach(btn=>{
    btn.onclick = ()=>{
      cart = cart.filter(line=>line.productId!==Number(btn.dataset.cartRemove));
      renderCart(products);
    };
  });
}

/* =========================================================
   SECTION 40: FILE DOWNLOAD HELPER
   ========================================================= */
function downloadFile(filename,content,type) {
  const blob = new Blob([content],{type});
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");

  a.href = url;
  a.download = filename;

  document.body.appendChild(a);
  a.click();
  a.remove();

  setTimeout(()=>URL.revokeObjectURL(url),1000);
}

/* =========================================================
   SECTION 41: DOWNLOAD JSON BACKUP
   ========================================================= */
async function downloadBackup() {
  const [products,sales] = await Promise.all([
    allRecords("products"),
    allRecords("sales")
  ]);

  const data = {
    app:"Crumb & Co. Bakery Sales Monitoring",
    version:1,
    exportedAt:new Date().toISOString(),
    products,
    sales
  };

  downloadFile(
    `bakery-backup-${today()}.json`,
    JSON.stringify(data,null,2),
    "application/json"
  );

  toast("Backup download started.");
}

/* =========================================================
   SECTION 42: RESTORE JSON BACKUP
   Validates the file before replacing current records.
   ========================================================= */
function readLegacyBrowserData() {
  return new Promise((resolve,reject)=>{
    if (!("indexedDB" in window)) {
      reject(new Error("This browser does not support importing previous browser data."));
      return;
    }

    let newlyCreated = false;
    const request = indexedDB.open("CrumbCoBakeryDB");
    request.onupgradeneeded = ()=>{ newlyCreated = true; };
    request.onerror = ()=>reject(request.error||new Error("Previous browser data could not be opened."));
    request.onblocked = ()=>reject(new Error("Close other tabs using the previous version and try again."));
    request.onsuccess = ()=>{
      const database = request.result;
      if (newlyCreated) {
        database.close();
        const deletion = indexedDB.deleteDatabase("CrumbCoBakeryDB");
        deletion.onsuccess = ()=>resolve({products:[],sales:[]});
        deletion.onerror = ()=>reject(deletion.error||new Error("Temporary database cleanup failed."));
        deletion.onblocked = ()=>reject(new Error("Close other tabs using the previous version and try again."));
        return;
      }
      if (
        !database.objectStoreNames.contains("products") ||
        !database.objectStoreNames.contains("sales")
      ) {
        database.close();
        resolve({products:[],sales:[]});
        return;
      }

      const transaction = database.transaction(["products","sales"],"readonly");
      const productsRequest = transaction.objectStore("products").getAll();
      const salesRequest = transaction.objectStore("sales").getAll();
      transaction.oncomplete = ()=>{
        database.close();
        resolve({
          products:productsRequest.result||[],
          sales:salesRequest.result||[]
        });
      };
      transaction.onerror = ()=>{
        database.close();
        reject(transaction.error||new Error("Previous browser data could not be read."));
      };
      transaction.onabort = ()=>{
        database.close();
        reject(transaction.error||new Error("Previous browser data import was cancelled."));
      };
    };
  });
}

async function importLegacyBrowserData() {
  const data = await readLegacyBrowserData();
  if (!data.products.length && !data.sales.length) {
    toast("No data from the previous browser-only version was found.");
    return;
  }
  if (!confirm("Import previous browser-only data? This replaces products and sales on the server. Account data is not imported.")) {
    return;
  }
  await replaceAllRecords(data.products,data.sales);
  await refreshPage();
  toast("Previous browser data imported successfully.");
}

async function restoreBackup(file) {
  if (!file) return;

  if (!confirm("Restore this backup? It will replace all products and sales stored on the bakery server.")) {
    $("backup-file").value = "";
    return;
  }

  try {
    const data = JSON.parse(await file.text());

    if (
      data.app!=="Crumb & Co. Bakery Sales Monitoring" ||
      data.version!==1 ||
      !Array.isArray(data.products) ||
      !Array.isArray(data.sales)
    ) {
      throw new Error("This is not a supported bakery backup.");
    }

    const ids = new Set();

    for (const p of data.products) {
      if (
        !Number.isSafeInteger(p.id) || p.id<1 ||
        ids.has(p.id) ||
        typeof p.name!=="string" || !p.name.trim() ||
        !Number.isFinite(p.price) || p.price<0 ||
        !Number.isSafeInteger(p.stock) || p.stock<0
      ) {
        throw new Error("The backup contains invalid product data.");
      }

      ids.add(p.id);
    }

    const saleIds = new Set();

    for (const s of data.sales) {
      if (
        !Number.isSafeInteger(s.id) || s.id<1 ||
        saleIds.has(s.id) ||
        typeof s.receipt!=="string" || !s.receipt ||
        !Number.isFinite(Date.parse(s.timestamp)) ||
        !Array.isArray(s.lines) || !s.lines.length ||
        !Number.isFinite(s.total) || s.total<0
      ) {
        throw new Error("The backup contains invalid sales data.");
      }

      saleIds.add(s.id);

      let total = 0;
      let units = 0;

      for (const line of s.lines) {
        if (
          typeof line.name!=="string" ||
          !Number.isFinite(line.price) || line.price<0 ||
          !Number.isSafeInteger(line.quantity) || line.quantity<1 ||
          !Number.isFinite(line.subtotal) || line.subtotal<0
        ) {
          throw new Error("The backup contains an invalid sale item.");
        }

        total += line.subtotal;
        units += line.quantity;
      }

      if (
        Math.abs(Math.round(total*100)/100-s.total)>0.01 ||
        units!==s.units
      ) {
        throw new Error("A sale total in the backup does not match its items.");
      }
    }

    await replaceAllRecords(data.products,data.sales);
    await refreshPage();
    toast("Backup restored successfully.");
  } catch(err) {
    showError(err);
  } finally {
    $("backup-file").value = "";
  }
}

/* =========================================================
   SECTION 43: EXPORT SALES REPORT TO CSV
   Can be opened using spreadsheet software.
   ========================================================= */
async function exportCSV() {
  const sales = await allRecords("sales");

  const rows = [[
    "Receipt","Date","Product","Quantity",
    "Unit Price","Line Total","Sale Total"
  ]];

  for (const s of sales) {
    for (const line of s.lines) {
      rows.push([
        s.receipt,
        localDate(s.timestamp),
        line.name,
        line.quantity,
        line.price,
        line.subtotal,
        s.total
      ]);
    }
  }

  const csv = rows.map(row=>row.map(value=>{
    let text = String(value??"");

    // Prevent formula injection in spreadsheet applications.
    if (/^[=+\-@]/.test(text)) text = "'"+text;

    return '"'+text.replace(/"/g,'""')+'"';
  }).join(",")).join("\r\n");

  downloadFile(
    `bakery-sales-${today()}.csv`,
    "\uFEFF"+csv,
    "text/csv;charset=utf-8"
  );

  toast("Sales report export started.");
}

/* =========================================================
   SECTION 44: NAVIGATION EVENT LISTENERS
   ========================================================= */
document.querySelectorAll(".nav button").forEach(btn=>{
  btn.addEventListener("click",()=>goTo(btn.dataset.page));
});

document.querySelectorAll("[data-goto]").forEach(btn=>{
  btn.addEventListener("click",()=>goTo(btn.dataset.goto));
});

/* =========================================================
   SECTION 45: DASHBOARD QUICK ACTION EVENT LISTENERS
   Each button performs its intended action.
   ========================================================= */

// Quick Action 1: Open the actual New Sale form.
$("quick-new-sale").onclick = ()=>newSale().catch(showError);

// Quick Action 2: Open the actual Add Product form.
$("quick-add-product").onclick = ()=>productForm();

// Quick Action 3: Navigate to Inventory.
$("quick-view-inventory").onclick = ()=>goTo("inventory");

// Quick Action 4: Navigate to Reports.
$("quick-view-reports").onclick = ()=>goTo("reports");

/* =========================================================
   SECTION 46: OTHER BUTTON AND SEARCH EVENT LISTENERS
   ========================================================= */

// Header and Sales page buttons both open the Record Sale form.
$("header-sale").onclick = ()=>newSale().catch(showError);
$("sales-new").onclick = ()=>newSale().catch(showError);

// Product forms.
$("add-product").onclick = ()=>productForm();
$("inventory-add").onclick = ()=>productForm();

// Live product search and stock filter.
$("product-search").oninput = ()=>{
  allRecords("products").then(renderProducts).catch(showError);
};

$("product-filter").onchange = ()=>{
  allRecords("products").then(renderProducts).catch(showError);
};

// Live inventory search.
$("inventory-search").oninput = ()=>{
  allRecords("products").then(renderInventory).catch(showError);
};

// Sales search and date filter.
$("sales-search").oninput = ()=>{
  allRecords("sales")
    .then(s=>renderSales(s.sort((a,b)=>b.timestamp.localeCompare(a.timestamp))))
    .catch(showError);
};

$("sales-date").onchange = ()=>{
  allRecords("sales")
    .then(s=>renderSales(s.sort((a,b)=>b.timestamp.localeCompare(a.timestamp))))
    .catch(showError);
};

// Product Edit and Delete buttons are handled by event delegation.
$("products-table").addEventListener("click",e=>{
  const edit = e.target.closest("[data-edit]");
  const del = e.target.closest("[data-delete]");

  if (edit) {
    allRecords("products")
      .then(products=>productForm(products.find(p=>p.id===Number(edit.dataset.edit))))
      .catch(showError);
  }

  if (del) {
    removeProduct(del.dataset.delete).catch(showError);
  }
});

// Backup, restore, and CSV export controls.
$("backup-download").onclick = ()=>downloadBackup().catch(showError);
$("backup-choose").onclick = ()=>$("backup-file").click();
$("legacy-import").onclick = ()=>importLegacyBrowserData().catch(showError);
$("backup-file").onchange = ()=>restoreBackup($("backup-file").files[0]);
$("export-report").onclick = ()=>exportCSV().catch(showError);
$("print-report").onclick = ()=>window.print();
$("sign-out").onclick = ()=>signOut();
$("pending-users").addEventListener("click",updateAdminRequest);
document.querySelectorAll("[data-report-range]").forEach(button=>{
  button.onclick = ()=>{
    reportRange = button.dataset.reportRange;
    allRecords("sales").then(renderReports).catch(showError);
  };
});

/* =========================================================
   SECTION 47: START THE APPLICATION
   Opens storage and requires a valid local sign-in.
   ========================================================= */
(async function start() {
  try {
    const status = await apiRequest("/api/session");
    needsOwnerSetup = status.needsSetup;
    if (status.user) {
      enterDashboard(status.user);
    } else {
      renderAuth();
    }
  } catch(error) {
    console.error(error);
    $("auth-root").innerHTML = `
      <section class="auth-card">
        <h1>Bakery server is unavailable</h1>
        <p class="subtitle">Start the server with <code>python server.py</code>, then open <code>http://127.0.0.1:8000</code>. Do not open this page directly as a file.</p>
        <p class="muted">${escapeHTML(error.message||"Unknown storage error")}</p>
        <button class="btn primary" id="retry-server" type="button">Retry connection</button>
      </section>`;
    $("retry-server").onclick = ()=>location.reload();
  }
})();