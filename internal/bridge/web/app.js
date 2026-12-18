const $ = (selector, root = document) => root.querySelector(selector);
const mode = document.body.dataset.mode;
const csrf = $('meta[name="csrf-token"]').content;

function element(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (className) node.className = className;
  return node;
}

function notice(node, message = "", bad = false) {
  node.textContent = message;
  node.hidden = !message;
  node.classList.toggle("error", bad);
}

async function api(path, payload) {
  const options = payload === undefined ? {} : {
    method: "POST",
    headers: {"Content-Type": "application/json", "X-CSRF-Token": csrf},
    body: JSON.stringify(payload)
  };
  const response = await fetch(path, options);
  if (response.status === 204) return;
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || "The request failed. Please try again.");
  return data;
}

for (const button of document.querySelectorAll("[data-theme]")) {
  const current = () => document.documentElement.dataset.theme ||
    (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
  const label = () => button.setAttribute("aria-label", current() === "dark" ? "Switch to light theme" : "Switch to dark theme");
  label();
  button.addEventListener("click", () => {
    const next = current() === "dark" ? "light" : "dark";
    document.documentElement.dataset.theme = next;
    try { localStorage.setItem("lite-mail-theme", next); } catch { /* Theme still applies to this page. */ }
    label();
  });
}

function handleForm(form, onSubmit) {
  form.addEventListener("submit", async event => {
    event.preventDefault();
    const output = $(".notice", form);
    const button = $('button:not([type="button"])', form);
    button.disabled = true;
    notice(output);
    try {
      const message = await onSubmit(Object.fromEntries(new FormData(form)));
      notice(output, message);
    } catch (error) {
      notice(output, error.message, true);
    } finally {
      button.disabled = false;
    }
  });
}

if (mode === "login") {
  handleForm($("#login-form"), async fields => {
    await api("/api/login", fields);
    location.reload();
  });
}

const smtpForm = $("#smtp-form");
let fillSMTP;
if (smtpForm) {
  const test = $("#test-smtp");
  const save = $("#save-smtp");
  const output = $(".notice", smtpForm);
  let receipt = "";
  const readSMTP = () => {
    const {setup_key, admin_password, ...config} = Object.fromEntries(new FormData(smtpForm));
    config.port = Number(config.port);
    return {config, setup_key, admin_password, receipt};
  };
  fillSMTP = config => {
    for (const field of ["host", "port", "username", "from", "name", "encryption"]) {
      if (config[field]) smtpForm.elements.namedItem(field).value = config[field];
    }
  };
  smtpForm.addEventListener("input", event => {
    if (event.target.name === "admin_password") return;
    receipt = "";
    save.disabled = true;
    notice(output);
  });
  smtpForm.elements.namedItem("encryption").addEventListener("change", event => {
    const port = smtpForm.elements.namedItem("port");
    if (["25", "465", "587"].includes(port.value)) {
      port.value = {starttls: "587", tls: "465", none: "25"}[event.target.value];
    }
  });
  test.addEventListener("click", async () => {
    if (!smtpForm.reportValidity()) return;
    const request = readSMTP();
    const snapshot = JSON.stringify(request.config);
    test.disabled = true;
    save.disabled = true;
    notice(output, "Testing SMTP connection…");
    try {
      delete request.admin_password;
      const data = await api("/api/smtp/test", request);
      if (snapshot !== JSON.stringify(readSMTP().config) || request.setup_key !== readSMTP().setup_key) {
        notice(output, "Settings changed during the test. Test again.", true);
        return;
      }
      receipt = data.receipt;
      save.disabled = false;
      notice(output, "Connection passed. You can save these settings.");
    } catch (error) {
      receipt = "";
      notice(output, error.message, true);
    } finally {
      test.disabled = false;
    }
  });
  smtpForm.addEventListener("submit", async event => {
    event.preventDefault();
    if (!receipt) return;
    const payload = readSMTP();
    save.disabled = true;
    test.disabled = true;
    try {
      await api("/api/smtp/save", payload);
      receipt = "";
      if (mode === "setup") {
        location.reload();
        return;
      }
      smtpForm.elements.namedItem("password").value = "";
      notice(output, "SMTP settings saved.");
      await loadDashboard(false);
    } catch (error) {
      notice(output, error.message, true);
      save.disabled = !receipt;
    } finally {
      test.disabled = false;
    }
  });
}

let dashboardData;
const titles = {overview: "Overview", smtp: "SMTP settings", connections: "Connections", activity: "Sending activity", settings: "Instance settings"};

function updateView() {
  const hash = location.hash.slice(1);
  const current = Object.hasOwn(titles, hash) ? hash : "overview";
  for (const section of document.querySelectorAll("[data-view]")) section.hidden = section.id !== current;
  for (const link of document.querySelectorAll("[data-nav]")) {
    if (link.dataset.nav === current) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  }
  $("#breadcrumb").textContent = titles[current];
}

function dateCell(timestamp) {
  const date = new Date(timestamp * 1000);
  const node = element("time", date.toLocaleString(undefined, {dateStyle: "medium", timeStyle: "short"}));
  node.dateTime = date.toISOString();
  return node;
}

function empty(icon, title, description) {
  const node = element("div", undefined, "empty");
  const symbol = element("span", icon, "empty-icon");
  symbol.setAttribute("aria-hidden", "true");
  node.append(symbol, element("strong", title), element("p", description));
  return node;
}

function table(columns) {
  const wrap = element("div", undefined, "table-wrap");
  const node = element("table");
  const header = node.createTHead().insertRow();
  for (const column of columns) {
    const th = element("th", column);
    th.scope = "col";
    header.append(th);
  }
  const tbody = node.createTBody();
  wrap.append(node);
  return {wrap, tbody};
}

function historyView(target, rows, detailed) {
  if (!rows.length) {
    const filtered = detailed && $("#activity-filter").value !== "all";
    target.replaceChildren(empty("↗", filtered ? "No matching results" : "No sends recorded",
      filtered ? "Choose another filter to see more results." : "SMTP results appear here after a connected client sends email."));
    return;
  }
  const {wrap, tbody} = table(detailed ? ["When", "Client", "Result", "Details"] : ["When", "Client", "Result"]);
  for (const entry of rows) {
    const result = entry.result;
    const row = tbody.insertRow();
    row.insertCell().append(dateCell(entry.at));
    row.insertCell().textContent = entry.client;
    const names = {accepted: "Accepted", partial: "Partial", failed: "Failed", unknown: "Unknown"};
    row.insertCell().append(element("span", names[result.status], "pill " + result.status));
    if (detailed) {
      const cell = row.insertCell();
      cell.append(element("strong", result.accepted_recipients + " accepted"));
      if (result.error) cell.append(element("p", result.error));
      for (const recipient of result.rejected_recipients || []) {
        cell.append(element("p", recipient.field + "[" + recipient.index + "] · SMTP " + recipient.smtp_code));
      }
      if (result.message_id) cell.append(element("code", result.message_id, "break"));
    }
  }
  target.replaceChildren(wrap);
}

function connectionsView(rows) {
  const target = $("#connection-list");
  if (!rows.length) {
    target.replaceChildren(empty("⊞", "No connected clients", "Add the MCP URL to a client to start an OAuth connection."));
    return;
  }
  const {wrap, tbody} = table(["Client", "Authorized", "Grant expires", "Access"]);
  for (const connection of rows) {
    const row = tbody.insertRow();
    row.insertCell().textContent = connection.name;
    row.insertCell().append(dateCell(connection.created));
    row.insertCell().append(dateCell(connection.expires));
    const revoke = element("button", "Revoke", "button secondary");
    revoke.type = "button";
    revoke.setAttribute("aria-label", "Revoke access for " + connection.name);
    revoke.addEventListener("click", async () => {
      if (!confirm("Revoke sending access for " + connection.name + "?")) return;
      revoke.disabled = true;
      try {
        await api("/api/connections/revoke", {id: connection.id});
        await loadDashboard(false);
        notice($("#dashboard-notice"), "Access revoked.");
      } catch (error) {
        notice($("#dashboard-notice"), error.message, true);
        revoke.disabled = false;
      }
    });
    row.insertCell().append(revoke);
  }
  target.replaceChildren(wrap);
}

function fullHistory() {
  if (!dashboardData) return;
  const filter = $("#activity-filter").value;
  const list = dashboardData.history.filter(row => filter === "all" ||
    (filter === "accepted" ? row.result.status === "accepted" : row.result.status !== "accepted"));
  historyView($("#full-activity"), list, true);
}

async function loadDashboard(fillForms = true) {
  try {
    const data = await api("/api/dashboard");
    dashboardData = data;
    if (fillForms) {
      fillSMTP(data.smtp);
      const form = $("#limits-form");
      for (const [name, value] of Object.entries(data.limits)) form.elements.namedItem(name).value = value;
    }
    $("#smtp-stat").textContent = data.smtp.host ? "Configured" : "Setup needed";
    $("#connections-stat").textContent = data.connections.length;
    $("#acceptance-stat").textContent = data.history.filter(row =>
      row.result.status === "accepted" || row.result.status === "partial").length;
    historyView($("#recent-activity"), data.history.slice(0, 5), false);
    connectionsView(data.connections);
    fullHistory();
  } catch (error) {
    notice($("#dashboard-notice"), error.message, true);
  }
}

if (mode === "dashboard") {
  updateView();
  window.addEventListener("hashchange", updateView);
  loadDashboard();
  $("#activity-filter").addEventListener("change", fullHistory);
  $("#refresh").addEventListener("click", () => loadDashboard(false));
  $("#logout").addEventListener("click", async () => {
    try {
      await api("/api/logout", {});
      location.assign("/");
    } catch (error) {
      notice($("#dashboard-notice"), error.message, true);
    }
  });
  $("[data-copy]").addEventListener("click", async () => {
    const field = $(".copy-control input");
    try {
      await navigator.clipboard.writeText(field.value);
      $(".copy-status").textContent = "MCP endpoint copied.";
    } catch {
      field.select();
      $(".copy-status").textContent = "Endpoint selected. Copy it with your keyboard.";
    }
  });
  handleForm($("#limits-form"), async fields => {
    await api("/api/limits", Object.fromEntries(Object.entries(fields).map(([key, value]) => [key, Number(value)])));
    return "Sending limits saved.";
  });
  handleForm($("#password-form"), async fields => {
    await api("/api/password", fields);
    location.reload();
  });
}
