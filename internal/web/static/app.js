"use strict";

const $ = (selector) => document.querySelector(selector);
const all = (selector) => Array.from(document.querySelectorAll(selector));
const list = (value) => Array.isArray(value) ? value : [];
const numberFormat = new Intl.NumberFormat();
const dateFormat = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" });
const timeFormat = new Intl.DateTimeFormat(undefined, { hour: "numeric", minute: "2-digit" });
const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });
const svgNS = "http://www.w3.org/2000/svg";
const dash = "—";

const statuses = { online: "Online", offline: "Offline", down: "Down" };
const eventTypes = {
  new_device: ["New device", "warning"],
  connected: ["Connected", "online"],
  disconnected: ["Disconnected", "offline"],
  device_down: ["Device down", "down"],
  ip_changed: ["IP changed", "accent"],
  name_changed: ["Name changed", "accent"],
};
const kpis = [
  ["Online", "online", "online", "online"],
  ["Offline", "offline", "offline", "offline"],
  ["Down", "down", "down", "down"],
  ["New", "newDevices", "new", "warning"],
  ["Favorites", "favorites", "favorite", "accent"],
  ["Private MAC (LAA)", "randomMACs", "random", "warning"],
  ["Total", "total", "all", "accent"],
];
const deviceFields = [
  ["customName", "Custom name", "text"],
  ["owner", "Owner", "text"],
  ["type", "Type", "text"],
  ["comments", "Comments", "textarea"],
  ["isFavorite", "Favorite", "checkbox"],
  ["alertDown", "Alert on down", "checkbox"],
  ["alertEvents", "Alert on events", "checkbox"],
  ["staticIP", "Static IP", "checkbox"],
  ["isArchived", "Archived", "checkbox"],
];
const newDeviceFields = [
  ["mac", "MAC address", "text"],
  deviceFields[0],
  ["lastIP", "IP address", "text"],
  ...deviceFields.slice(1, 4),
];
const settingsSections = [
  ["Scanning", [
    ["scanIntervalSec", "Scan interval (seconds)", "number", { min: 10 }],
    ["offlineGraceScans", "Offline grace scans", "number", { min: 1 }],
    ["activeSweep", "Active sweep", "checkbox"],
    ["useArpScan", "Use arp-scan", "checkbox"],
    ["enableMDNS", "mDNS", "checkbox"],
    ["enableNBNS", "NBNS", "checkbox"],
    ["enableDNS", "DNS", "checkbox"],
    ["sleepWakeGuard", "Sleep/wake guard", "checkbox"],
  ]],
  ["Retention", [
    ["eventRetentionDays", "Event retention (days)", "number", { min: 1 }],
    ["historyRetentionDays", "Presence history retention (days)", "number", { min: 1 }],
  ]],
  ["Notifications", [
    ["notifyNewDevice", "New devices", "checkbox"],
    ["notifyDeviceDown", "Devices down", "checkbox"],
    ["notifyIPChange", "IP changes", "checkbox"],
    ["macOSNotify", "macOS native notifications", "checkbox"],
    ["webhookURL", "Webhook URL", "url"],
    ["webhookAuth", "Webhook auth", "password"],
    ["clearWebhookAuth", "Remove saved webhook auth", "checkbox"],
    ["ntfyURL", "ntfy URL", "url"],
    ["ntfyTopic", "ntfy topic", "text"],
    ["ntfyToken", "ntfy token", "password"],
    ["clearNtfyToken", "Remove saved ntfy token", "checkbox"],
  ]],
];
const integrationSections = [
  ["AsusWRT / Merlin", [
    ["asusEnabled", "Enable AsusWRT discovery", "checkbox"],
    ["asusURL", "URL", "text", { placeholder: "http://192.168.1.1" }],
    ["asusUsername", "Username", "text", { placeholder: "admin" }],
    ["asusPassword", "Password", "password"],
    ["clearAsusPassword", "Remove saved AsusWRT password", "checkbox"],
    ["asusInsecureTLS", "Allow self-signed TLS certificate", "checkbox"],
  ]],
  ["AdGuard Home", [
    ["adguardEnabled", "Enable AdGuard Home discovery", "checkbox"],
    ["adguardURL", "URL", "text", { placeholder: "http://192.168.1.2:3000" }],
    ["adguardUsername", "Username", "text", { placeholder: "admin" }],
    ["adguardPassword", "Password", "password"],
    ["clearAdGuardPassword", "Remove saved AdGuard password", "checkbox"],
    ["adguardInsecureTLS", "Allow self-signed TLS certificate", "checkbox"],
  ]],
  ["Tailscale", [
    ["tailscaleEnabled", "Discover online Tailscale peers via local tailscale CLI", "checkbox"],
    ["tailscaleCLIPath", "Tailscale CLI path", "text", { placeholder: "Auto-detect (optional custom path)" }],
  ]],
];
// Write-only secrets: the API returns only a has* flag, and a blank field keeps the stored value.
const secretFlags = {
  webhookAuth: "hasWebhookAuth",
  ntfyToken: "hasNtfyToken",
  asusPassword: "hasAsusPassword",
  adguardPassword: "hasAdGuardPassword",
};
const clearFlags = {
  clearWebhookAuth: "hasWebhookAuth",
  clearNtfyToken: "hasNtfyToken",
  clearAsusPassword: "hasAsusPassword",
  clearAdGuardPassword: "hasAdGuardPassword",
};
const secretPlaceholder = "Configured (leave blank to keep)";

const state = {
  view: "devices",
  filter: "all",
  stats: {},
  devices: [],
  selectedMACs: new Set(),
  sort: { field: "name", descending: false },
  events: [],
  liveEvents: [],
  eventFilters: { mac: "", type: "" },
  history: [],
  config: null,
  drawer: null,
};
let statsRequest = 0;
let devicesRequest = 0;
let eventsRequest = 0;
let historyRequest = 0;
let systemRequest = 0;
let wanRequest = 0;
let searchTimer;
let scanPosting = false;
let bulkPosting = false;
let liveStream = null;
let liveRetry;
const deviceUpdates = new Set();

function el(tag, className, ...children) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  node.append(...children);
  return node;
}

function button(label, className, action) {
  const node = el("button", className, label);
  node.type = "button";
  node.addEventListener("click", action);
  return node;
}

/**
 * Calls the JSON API, always declaring a JSON body on mutating requests (the server's CSRF check requires it),
 * opens the login dialog on 401, and throws on any error response.
 */
async function api(path, method = "GET", body) {
  const options = { method, cache: "no-store", credentials: "same-origin", headers: { Accept: "application/json" } };
  if (method !== "GET") options.headers["Content-Type"] = "application/json";
  if (body !== undefined) options.body = JSON.stringify(body);
  const response = await fetch(`/api${path}`, options);
  if (response.status === 401 && path !== "/login") requireLogin();
  const payload = response.status === 204 ? null : await response.json().catch(() => null);
  if (!response.ok || payload?.error) {
    throw new Error(payload?.error || `Request failed (HTTP ${response.status})`);
  }
  return payload;
}

function query(path, values) {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(values)) {
    if (value !== "" && value !== undefined) params.set(key, value);
  }
  return `${path}?${params}`;
}

function date(value) {
  const timestamp = Date.parse(value);
  return Number.isFinite(timestamp) && timestamp > -62135596800000 ? new Date(timestamp) : null;
}

function timeNode(value) {
  const parsed = date(value);
  if (!parsed) return el("span", "muted", dash);
  const node = el("time", "", dateFormat.format(parsed));
  node.dateTime = parsed.toISOString();
  return node;
}

function duration(value) {
  const seconds = Math.max(0, Math.floor(Number(value) || 0));
  const units = [[86400, "d"], [3600, "h"], [60, "m"], [1, "s"]];
  const parts = [];
  let remaining = seconds;
  for (const [size, suffix] of units) {
    if (remaining >= size) {
      parts.push(`${Math.floor(remaining / size)}${suffix}`);
      remaining %= size;
    }
  }
  return parts.slice(0, 2).join(" ") || "0s";
}

function bytes(size) {
  if (!Number.isFinite(size)) return dash;
  let value = size;
  let unit = 0;
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return `${unit ? value.toFixed(1) : value} ${units[unit]}`;
}

function message(node, text, isError = false) {
  node.textContent = text;
  node.hidden = !text;
  node.classList.toggle("error", isError);
}

function listMessage(node, text, isError = false) {
  const paragraph = el("p", "panel-message", text);
  paragraph.setAttribute("role", "status");
  paragraph.classList.toggle("error", isError);
  node.replaceChildren(paragraph);
}

function toast(label, text, tone = "accent") {
  const container = $("#toasts");
  const item = el("div", `toast ${tone}`, el("strong", "", label), el("span", "", ` · ${text}`));
  container.prepend(item);
  while (container.childElementCount > 4) container.lastElementChild.remove();
  setTimeout(() => item.remove(), 5500);
}

function statusIndicator(label, tone) {
  return el("span", `status ${tone}`, el("span", "dot"), label);
}

function statusOf(device) {
  const known = Object.hasOwn(statuses, device.status);
  return statusIndicator(known ? statuses[device.status] : "Unknown", known ? device.status : "offline");
}

function deviceName(device) {
  return device.customName || device.name || device.hostnameMDNS || device.hostnameDNS ||
    device.hostnameNBNS || device.lastIP || device.mac || "Unknown device";
}

function devicePath(mac) {
  return `/devices/${encodeURIComponent(mac)}`;
}

function renderScan() {
  const running = scanPosting || Boolean(state.stats.scanRunning);
  $("#scan-button").disabled = running;
  $("#scan-spinner").hidden = !running;
  $("#scan-label").textContent = running ? "Scanning…" : "Scan Now";
  const last = date(state.stats.lastScanAt);
  let label = "No completed scan";
  if (last) {
    const age = (Date.now() - last.getTime()) / 1000;
    const ms = state.stats.lastScanMs;
    const measured = Number.isFinite(ms) ? ` · ${ms < 1000 ? `${ms} ms` : `${(ms / 1000).toFixed(1)} s`}` : "";
    label = `Last scan ${age < 5 ? "just now" : `${duration(age)} ago`}${measured}`;
  }
  $("#scan-meta").textContent = label;
}

function renderStats() {
  for (const [, key, filter] of kpis) {
    const card = $(`#kpis [data-filter="${filter}"]`);
    card.querySelector(".kpi-value").textContent = Number.isFinite(state.stats[key]) ? numberFormat.format(state.stats[key]) : dash;
  }
  renderScan();
}

function setStats(stats) {
  if (!stats) return;
  state.stats = stats;
  message($("#stats-error"), "");
  renderStats();
}

async function loadStats() {
  const request = ++statsRequest;
  try {
    const stats = await api("/stats");
    if (request !== statsRequest) return;
    const completed = state.stats.scanRunning && !stats?.scanRunning;
    const advanced = state.stats.lastScanAt && stats?.lastScanAt !== state.stats.lastScanAt;
    setStats(stats);
    if (completed || advanced) refreshAfterScan();
  } catch (error) {
    if (request === statsRequest) message($("#stats-error"), `Scan status unavailable. ${error.message}`, true);
  }
}

function selectView(view) {
  state.view = view;
  for (const tab of all(".tabs button")) {
    const active = tab.dataset.view === view;
    if (active) tab.setAttribute("aria-current", "page");
    else tab.removeAttribute("aria-current");
    document.getElementById(tab.dataset.view).hidden = !active;
  }
  if (view === "devices") loadDevices();
  if (view === "events") loadEvents();
  if (view === "presence") loadHistory();
  if (view === "system") loadSystem();
  if (view === "settings" && !state.config) loadSettings();
  updateFilters();
}

function updateFilters() {
  for (const control of all("[data-filter]")) {
    const active = state.view === "devices" && control.dataset.filter === state.filter;
    control.setAttribute("aria-pressed", String(active));
  }
}

function selectFilter(filter) {
  clearTimeout(searchTimer);
  state.filter = filter;
  selectView("devices");
}

function sortValue(device, field) {
  if (field === "name") return deviceName(device);
  if (field === "lastSeen") return date(device.lastSeen)?.getTime() ?? -Infinity;
  return device[field] || "";
}

function renderSelection() {
  const count = state.selectedMACs.size;
  const selectAll = $("#select-devices");
  selectAll.checked = count > 0 && count === state.devices.length;
  selectAll.indeterminate = count > 0 && !selectAll.checked;
  selectAll.disabled = bulkPosting || !state.devices.length;
  const bar = $("#device-bulk");
  const restoreFocus = !count && bar.contains(document.activeElement);
  bar.hidden = count === 0;
  $("#selection-count").textContent = count ? `${numberFormat.format(count)} selected` : "";
  for (const control of bar.querySelectorAll("button")) control.disabled = bulkPosting;
  if (restoreFocus) selectAll.focus();
}

function syncSelection() {
  for (const checkbox of all(".device-select")) {
    checkbox.checked = state.selectedMACs.has(checkbox.value);
    checkbox.disabled = bulkPosting;
  }
  renderSelection();
}

function renderDevices() {
  const { field, descending } = state.sort;
  const devices = [...state.devices].sort((first, second) => {
    const a = sortValue(first, field);
    const b = sortValue(second, field);
    const order = typeof a === "number" ? Number(a > b) - Number(a < b) : collator.compare(a, b);
    return (descending ? -order : order) || collator.compare(first.mac, second.mac);
  });
  const rows = $("#device-rows");
  const focused = rows.contains(document.activeElement) ? document.activeElement : null;
  const focusedRow = focused?.closest("tr")?.dataset.mac;
  const focusedControl = [".device-select", ".star", ".device-name"].find((selector) => focused?.matches(selector));
  rows.replaceChildren(...devices.map(deviceRow));
  if (focusedRow && focusedControl) {
    const replacement = Array.from(rows.children).find((row) => row.dataset.mac === focusedRow);
    replacement?.querySelector(focusedControl)?.focus({ preventScroll: true });
  }
  $("#device-count").textContent = `${numberFormat.format(devices.length)} ${devices.length === 1 ? "device" : "devices"}`;
  message($("#device-message"), devices.length ? "" : "No devices match these filters.");
  renderSelection();
}

function deviceRow(device) {
  const row = el("tr", "device-row");
  row.dataset.mac = device.mac;
  const checkbox = el("input", "device-select");
  checkbox.type = "checkbox";
  checkbox.value = device.mac;
  checkbox.checked = state.selectedMACs.has(device.mac);
  checkbox.disabled = bulkPosting;
  checkbox.setAttribute("aria-label", `Select ${deviceName(device)}`);
  checkbox.addEventListener("change", () => {
    if (checkbox.checked) state.selectedMACs.add(device.mac);
    else state.selectedMACs.delete(device.mac);
    renderSelection();
  });
  const name = button(deviceName(device), "device-name", () => openDrawer(device));
  const badges = el("span", "badges");
  if (device.isNew) badges.append(el("span", "badge warning", "New"));
  if (device.isRandomMAC) badges.append(el("span", "badge accent", "LAA"));
  if (device.isFavorite) badges.append(el("span", "badge warning", "Favorite"));
  const star = button(device.isFavorite ? "★" : "☆", "icon-button star", () => toggleFavorite(device, star));
  star.setAttribute("aria-label", `Favorite ${deviceName(device)}`);
  star.setAttribute("aria-pressed", String(Boolean(device.isFavorite)));
  star.disabled = deviceUpdates.has(device.mac);
  row.append(
    el("td", "selection-cell", checkbox),
    el("td", "nowrap", statusOf(device)),
    el("td", "name-cell", name, badges),
    el("td", "mono nowrap", device.lastIP || dash),
    el("td", "mono nowrap", device.mac || dash),
    el("td", "", device.vendor || dash),
    el("td", "mono", device.interface || dash),
    el("td", "nowrap", timeNode(device.lastSeen)),
    el("td", "", star),
  );
  row.addEventListener("click", (event) => {
    if (!event.target.closest("button, .selection-cell")) openDrawer(device);
  });
  return row;
}

async function loadDevices() {
  const request = ++devicesRequest;
  const { filter } = state;
  const params = { q: $("#device-search").value.trim() };
  if (Object.hasOwn(statuses, filter)) params.status = filter;
  else if (filter !== "all") params[filter] = true;
  if (filter !== "archived" && filter !== "favorite") params.archived = false;
  try {
    const devices = await api(query("/devices", params));
    if (request !== devicesRequest) return;
    state.devices = list(devices);
    if (state.selectedMACs.size) {
      const visibleMACs = new Set(state.devices.map((device) => device.mac));
      for (const mac of state.selectedMACs) {
        if (!visibleMACs.has(mac)) state.selectedMACs.delete(mac);
      }
    }
    renderDevices();
  } catch (error) {
    if (request === devicesRequest) message($("#device-message"), `Could not load devices. ${error.message}`, true);
  }
}

async function updateSelectedDevices(event) {
  const control = event.currentTarget;
  const key = control.dataset.bulk;
  const macs = [...state.selectedMACs];
  if (bulkPosting || !macs.length) return;
  bulkPosting = true;
  syncSelection();
  try {
    const result = await api("/devices/bulk", "POST", { macs, update: { [key]: key !== "isNew" } });
    state.selectedMACs.clear();
    toast(control.textContent, `${numberFormat.format(result.updated)} updated`, "online");
    await Promise.all([loadDevices(), loadStats()]);
  } catch (error) {
    toast("Could not update selected devices", error.message, "down");
  } finally {
    bulkPosting = false;
    syncSelection();
  }
}

async function addDevice(event) {
  event.preventDefault();
  const form = event.currentTarget;
  const dialog = $("#add-device-dialog");
  const result = $("#add-device-message");
  const fields = readFields(form, newDeviceFields);
  fields.mac = fields.mac.trim();
  fields.lastIP = fields.lastIP.trim();
  const payload = Object.fromEntries(Object.entries(fields).filter(([, value]) => value !== ""));
  setFormDisabled(form, true);
  $("#add-device-close").disabled = true;
  message(result, "Adding device…");
  try {
    const device = await api("/devices", "POST", payload);
    dialog.close();
    toast("Device added", device ? deviceName(device) : payload.mac, "online");
    await Promise.all([loadDevices(), loadStats()]);
  } catch (error) {
    message(result, error.message, true);
  } finally {
    setFormDisabled(form, false);
    $("#add-device-close").disabled = false;
    if (dialog.open) form.elements.mac.focus();
  }
}

async function importDevices(event) {
  const input = event.currentTarget;
  const file = input.files[0];
  input.value = "";
  if (!file) return;
  const control = $("#import-devices");
  control.disabled = true;
  try {
    const result = await api("/devices/import.csv", "POST", { csv: await file.text() });
    toast("CSV import finished", `${numberFormat.format(result.imported)} imported · ${numberFormat.format(result.skipped)} skipped`);
    await Promise.all([loadDevices(), loadStats()]);
  } catch (error) {
    toast("Could not import CSV", error.message, "down");
  } finally {
    control.disabled = false;
  }
}

async function toggleFavorite(device, star) {
  if (deviceUpdates.has(device.mac)) return;
  deviceUpdates.add(device.mac);
  star.disabled = true;
  try {
    const update = await api(devicePath(device.mac), "PATCH", { isFavorite: !device.isFavorite });
    state.devices = state.devices.map((row) => row.mac === device.mac ? update : row);
    await Promise.all([loadDevices(), loadStats()]);
  } catch (error) {
    toast("Could not update favorite", error.message, "down");
  } finally {
    deviceUpdates.delete(device.mac);
    const row = all(".device-row").find((candidate) => candidate.dataset.mac === device.mac);
    if (row) row.querySelector(".star").disabled = false;
  }
}

function eventPresentation(event) {
  return Object.hasOwn(eventTypes, event.type) ? eventTypes[event.type] : [event.type || "Event", "offline"];
}

function eventRow(event) {
  const [label, tone] = eventPresentation(event);
  const identity = el("span", "", el("span", `badge ${tone}`, label),
    event.deviceName || "", " ", el("span", "mono muted", [event.mac, event.ip].filter(Boolean).join(" · ")));
  const row = el("article", "event-item", identity, timeNode(event.timestamp));
  if (event.details) row.append(el("p", "event-details", event.details));
  return row;
}

function mergeEvents(events, limit) {
  const unique = new Map();
  for (const event of events) {
    unique.set(event.id || JSON.stringify([event.mac, event.type, event.timestamp, event.ip, event.details]), event);
  }
  return Array.from(unique.values()).sort((first, second) =>
    (date(second.timestamp) - date(first.timestamp)) || ((second.id || 0) - (first.id || 0))).slice(0, limit);
}

function renderEvents(node, events, limit) {
  if (!events.length) return listMessage(node, "No events found.");
  node.replaceChildren(...mergeEvents(events, limit).map(eventRow));
}

/**
 * Normalizes a MAC typed in any common form (colon, dash, Cisco dot, bare hex, any case) to lowercase
 * colon format; input that is not a full MAC is lowercased with dashes turned into colons.
 */
function normalizeMac(value) {
  const raw = String(value ?? "").trim().toLowerCase();
  const hex = raw.replace(/[^0-9a-f]/g, "");
  if (hex.length === 12 && /^[0-9a-f:.-]+$/.test(raw)) return hex.match(/../g).join(":");
  return raw.replace(/-/g, ":");
}

/** Reports whether a live event passes the current Events filters. */
function matchesEvent(event) {
  const { mac, type } = state.eventFilters;
  return (!type || type === event.type) && (!mac || normalizeMac(mac) === normalizeMac(event.mac));
}

async function loadEvents() {
  const request = ++eventsRequest;
  try {
    const events = await api(query("/events", { ...state.eventFilters, limit: 200 }));
    if (request !== eventsRequest) return;
    state.events = mergeEvents([...state.liveEvents.filter(matchesEvent), ...list(events)], 200);
    renderEvents($("#event-list"), state.events, 200);
  } catch (error) {
    if (request === eventsRequest) listMessage($("#event-list"), `Could not load events. ${error.message}`, true);
  }
}

function field([name, label, type, { min, placeholder } = {}], values) {
  const control = el(type === "textarea" ? "textarea" : "input");
  control.name = name;
  if (type !== "textarea") control.type = type;
  if (placeholder) control.placeholder = placeholder;
  if (type === "number") {
    control.min = String(min);
    control.required = true;
  }
  if (type === "password") control.autocomplete = "new-password";
  const labelNode = el("span", "", label);
  const node = type === "checkbox" ? el("label", "check", control, labelNode)
    : el("label", type === "textarea" ? "field wide" : "field", labelNode, control);
  populateField(node, control, values);
  return node;
}

function populateField(node, control, values) {
  if (Object.hasOwn(secretFlags, control.name)) {
    control.value = "";
    control.placeholder = values[secretFlags[control.name]] ? secretPlaceholder : "";
  } else if (Object.hasOwn(clearFlags, control.name)) {
    control.checked = false;
    node.hidden = !values[clearFlags[control.name]];
  } else if (control.type === "checkbox") {
    control.checked = Boolean(values[control.name]);
  } else {
    control.value = values[control.name] ?? "";
  }
}

function readFields(form, fields) {
  return Object.fromEntries(fields.map(([name, , type]) => {
    const input = form.elements.namedItem(name);
    if (type === "checkbox") return [name, input.checked];
    if (type === "number") return [name, input.valueAsNumber];
    return [name, input.value];
  }));
}

function renderDrawerTitle(device) {
  $("#drawer-title").textContent = deviceName(device);
  $("#drawer-meta").replaceChildren(statusOf(device), ` · ${device.mac}`, device.lastIP ? ` · ${device.lastIP}` : "",
    ` · IPv6 ${device.ipv6 || dash}`);
}

function setFormDisabled(form, disabled) {
  for (const control of form.elements) control.disabled = disabled;
}

function renderDeviceEditor(device, drawer) {
  const form = el("form", "drawer-section", el("h3", "", "Device settings"));
  const fields = el("div", "field-grid", ...deviceFields.map((definition) => field(definition, device)));
  const acknowledge = field(["acknowledgeNew", "Acknowledge new device", "checkbox"], {});
  acknowledge.hidden = !device.isNew;
  fields.append(acknowledge);
  const save = el("button", "primary", "Save device");
  const remove = button("Delete device", "danger", async () => {
    if (!window.confirm(`Delete ${deviceName(drawer.device)}?`)) return;
    setFormDisabled(form, true);
    message(result, "Deleting device…");
    try {
      await api(devicePath(drawer.mac), "DELETE");
      if (state.drawer === drawer) $("#device-drawer").close();
      toast("Device deleted", deviceName(drawer.device));
      await Promise.all([loadDevices(), loadStats()]);
    } catch (error) {
      message(result, `Could not delete device. ${error.message}`, true);
    } finally {
      setFormDisabled(form, false);
    }
  });
  const result = el("p", "message");
  result.setAttribute("role", "status");
  form.append(fields, el("div", "actions", save, remove), result);
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const update = readFields(form, deviceFields);
    if (form.elements.acknowledgeNew.checked) update.isNew = false;
    setFormDisabled(form, true);
    message(result, "Saving device…");
    try {
      drawer.device = await api(devicePath(drawer.mac), "PATCH", update);
      acknowledge.hidden = !drawer.device.isNew;
      form.elements.acknowledgeNew.checked = false;
      if (state.drawer === drawer) renderDrawerTitle(drawer.device);
      message(result, "Device saved.");
      await Promise.all([loadDevices(), loadStats()]);
    } catch (error) {
      message(result, `Could not save device. ${error.message}`, true);
    } finally {
      setFormDisabled(form, false);
    }
  });
  return form;
}

function renderTools(device) {
  const result = el("div", "message");
  result.setAttribute("role", "status");
  const actions = el("div", "actions");
  const section = el("section", "drawer-section", el("h3", "", "Network tools"), actions, result);
  const tools = [
    ["Wake-on-LAN", "wol", { mac: device.mac }, () => "Wake-on-LAN packet sent."],
    ["Ping", "ping", { host: device.lastIP }, (value) => [
      value.reachable ? `Reachable${Number.isFinite(value.latencyMs) ? ` · ${value.latencyMs} ms` : ""}` : "Host did not respond.",
      value.output,
    ].filter(Boolean).join("\n")],
    ["Fast port scan", "portscan", { host: device.lastIP }, (value) => {
      const open = list(value.open);
      if (!open.length) return "No open ports found.";
      return el("div", "", `Open ports on ${value.host || device.lastIP}`,
        el("ul", "port-list", ...open.map(({ port, service }) =>
          el("li", "badge accent mono", service ? `${port} / ${service}` : String(port)))));
    }],
    ["DNS Lookup", "dns", { host: device.lastIP || device.name }, (value) => [
      `Names: ${list(value.names).join(", ") || dash}`,
      `Addresses: ${list(value.addresses).join(", ") || dash}`,
    ].join("\n")],
  ];
  const controls = tools.map(([label, tool, payload, summarize]) => {
    const control = button(label, "", async () => {
      controls.forEach((entry) => { entry.disabled = true; });
      message(result, `${label} in progress…`);
      try {
        result.replaceChildren(summarize(await api(`/tools/${tool}`, "POST", payload)));
      } catch (error) {
        message(result, error.message, true);
      } finally {
        controls.forEach((entry) => { entry.disabled = entry.dataset.available !== "true"; });
      }
    });
    control.disabled = !Object.values(payload)[0];
    control.dataset.available = String(!control.disabled);
    return control;
  });
  actions.append(...controls);
  if (!device.lastIP) message(result, "Ping and port scan require a detected IP address.");
  return section;
}

function sessionRow(session) {
  const started = timeNode(session.startedAt);
  const ended = session.endedAt ? timeNode(session.endedAt) : el("span", "online", "Active");
  return el("div", "session-item", el("span", "", started, " → ", ended),
    el("span", "mono muted", session.ip || dash),
    session.endedAt ? el("span", "muted", duration(session.durationSeconds)) : "");
}

async function loadDrawerList(drawer, path, node, render) {
  try {
    const entries = list(await api(query(`${devicePath(drawer.mac)}/${path}`, { limit: 50 })));
    if (state.drawer === drawer) render(entries);
  } catch (error) {
    if (state.drawer === drawer) listMessage(node, `Could not load ${path}. ${error.message}`, true);
  }
}

async function openDrawer(device) {
  const dialog = $("#device-drawer");
  const drawer = { mac: device.mac, device, events: [] };
  state.drawer = drawer;
  renderDrawerTitle(device);
  const content = $("#drawer-content");
  listMessage(content, "Loading device details…");
  if (!dialog.open) dialog.showModal();
  dialog.append($("#toasts"));
  $("#drawer-close").focus();
  try {
    drawer.device = await api(devicePath(drawer.mac));
    if (state.drawer !== drawer) return;
    renderDrawerTitle(drawer.device);
    const sessions = el("div", "");
    const events = el("div", "");
    drawer.eventList = events;
    listMessage(sessions, "Loading sessions…");
    listMessage(events, "Loading events…");
    content.replaceChildren(
      renderDeviceEditor(drawer.device, drawer),
      renderTools(drawer.device),
      el("section", "drawer-section", el("h3", "", "Recent sessions"), sessions),
      el("section", "drawer-section", el("h3", "", "Recent events"), events),
    );
    content.scrollTop = 0;
    loadDrawerList(drawer, "sessions", sessions, (entries) => {
      if (entries.length) sessions.replaceChildren(...entries.map(sessionRow));
      else listMessage(sessions, "No sessions recorded.");
    });
    loadDrawerList(drawer, "events", events, (entries) => {
      drawer.events = mergeEvents([...drawer.events, ...entries], 50);
      renderEvents(events, drawer.events, 50);
    });
  } catch (error) {
    if (state.drawer === drawer) listMessage(content, `Could not load device details. ${error.message}`, true);
  }
}

function svg(tag, attributes, value) {
  const node = document.createElementNS(svgNS, tag);
  for (const [key, attribute] of Object.entries(attributes)) node.setAttribute(key, attribute);
  if (value !== undefined) node.textContent = value;
  return node;
}

function renderHistory() {
  const container = $("#chart");
  if (!state.history.length) return listMessage(container, "No presence history recorded.");
  const width = Math.max(260, Math.round(container.clientWidth - 36));
  const height = width < 480 ? 200 : 260;
  const top = 14;
  const left = 38;
  const right = width - 18;
  const bottom = height - 29;
  const end = Math.max(Date.now(), state.history.at(-1).timestamp);
  const start = end - 24 * 60 * 60 * 1000;
  const points = state.history.filter((point) => point.timestamp >= start);
  if (!points.length) return listMessage(container, "No presence history recorded in the last 24 hours.");
  const largest = points.reduce((maximum, point) => Math.max(maximum, point.online, point.offline, point.down), 0);
  const rawStep = Math.max(1, largest / 4);
  const magnitude = 10 ** Math.floor(Math.log10(rawStep));
  const step = [1, 2, 5, 10].find((size) => size * magnitude >= rawStep) * magnitude;
  const maximum = Math.max(step, Math.ceil(largest / step) * step);
  const x = (timestamp) => left + (timestamp - start) / (end - start) * (right - left);
  const y = (count) => bottom - count / maximum * (bottom - top);
  const chart = svg("svg", { viewBox: `0 0 ${width} ${height}`, role: "img", "aria-labelledby": "chart-title" });
  chart.append(svg("title", { id: "chart-title" }, "Online, offline and down devices over the last 24 hours"));
  for (let tick = 0; tick <= maximum; tick += step) {
    chart.append(
      svg("line", { x1: left, x2: right, y1: y(tick), y2: y(tick), class: "gridline" }),
      svg("text", { x: left - 6, y: y(tick) + 4, "text-anchor": "end" }, tick),
    );
  }
  const columns = width < 480 ? 2 : 4;
  for (let column = 0; column <= columns; column += 1) {
    const timestamp = start + (end - start) * column / columns;
    const anchor = column === 0 ? "start" : column === columns ? "end" : "middle";
    chart.append(svg("text", { x: x(timestamp), y: height - 7, "text-anchor": anchor }, timeFormat.format(timestamp)));
  }
  const coordinate = (point, series) => `${x(point.timestamp)},${y(point[series])}`;
  for (const series of ["online", "offline", "down"]) {
    const group = svg("g", { class: series });
    const path = `M ${points.map((point) => coordinate(point, series)).join(" L ")}`;
    if (series === "online" && points.length > 1) {
      const area = `${path} L ${x(points.at(-1).timestamp)},${bottom} L ${x(points[0].timestamp)},${bottom} Z`;
      group.append(svg("path", { d: area, class: "series-area" }));
    }
    group.append(svg("path", { d: path, class: "series-line" }));
    const latest = points.at(-1);
    const marker = svg("circle", { cx: x(latest.timestamp), cy: y(latest[series]), r: 3.5, fill: "currentColor" });
    marker.append(svg("title", {}, `${statuses[series]}: ${latest[series]} at ${dateFormat.format(latest.timestamp)}`));
    group.append(marker);
    chart.append(group);
  }
  container.replaceChildren(chart);
}

async function loadHistory() {
  const request = ++historyRequest;
  try {
    const points = list(await api(query("/history", { hours: 24 })));
    if (request !== historyRequest) return;
    state.history = points.map((point) => ({
      timestamp: date(point.timestamp)?.getTime(),
      online: Math.max(0, Number(point.online) || 0),
      offline: Math.max(0, Number(point.offline) || 0),
      down: Math.max(0, Number(point.down) || 0),
    })).filter((point) => Number.isFinite(point.timestamp)).sort((a, b) => a.timestamp - b.timestamp);
    renderHistory();
  } catch (error) {
    if (request === historyRequest) listMessage($("#chart"), `Could not load presence history. ${error.message}`, true);
  }
}

function interfaceRow(network) {
  let status = statusIndicator("Inactive", "offline");
  if (network.skipped) status = statusIndicator("Skipped", "warning");
  else if (network.isUp) status = statusIndicator("Active", "online");
  const name = el("td", "mono", network.name || dash);
  if (network.isDefault) name.append(" ", el("span", "badge accent", "Default"));
  return el("tr", "", name, el("td", "nowrap", status),
    el("td", "mono", network.mac || dash),
    el("td", "mono", list(network.ipv4).join(", ") || dash),
    el("td", "mono", list(network.ipv6).join(", ") || dash),
    el("td", "mono", list(network.cidrs).join(", ") || dash),
    el("td", "", network.skipReason || dash));
}

async function loadSystem() {
  const request = ++systemRequest;
  const container = $("#system-content");
  listMessage(container, "Loading system information…");
  try {
    const info = await api("/system");
    if (request !== systemRequest) return;
    const metrics = [
      ["Host", info.hostname],
      ["OS / architecture", [info.os, info.arch].filter(Boolean).join(" / ")],
      ["CPU cores", info.numCPU],
      ["Go version", info.goVersion],
      ["Uptime", Number.isFinite(info.uptimeSec) ? duration(info.uptimeSec) : dash],
      ["Memory (MB)", Number.isFinite(info.memoryMB) ? info.memoryMB.toFixed(1) : dash],
      ["Goroutines", info.goroutines],
      ["Database size", bytes(info.dbSizeBytes)],
      ["OUI entries", Number.isFinite(info.ouiEntries) ? numberFormat.format(info.ouiEntries) : dash],
      ["arp-scan", info.arpScanAvailable ? statusIndicator("Available", "online") : statusIndicator("Unavailable", "warning")],
    ];
    const cards = el("dl", "metrics", ...metrics.map(([label, value]) =>
      el("div", "metric", el("dt", "", label), el("dd", "", value instanceof Node ? value : String(value ?? dash)))));
    const interfaces = list(info.interfaces);
    const table = el("div", "table-scroll");
    if (interfaces.length) {
      const headings = ["Interface", "Scan status", "MAC address", "IPv4", "IPv6", "Subnets", "Skip reason"];
      table.append(el("table", "", el("thead", "", el("tr", "", ...headings.map((label) => {
        const heading = el("th", "", label);
        heading.scope = "col";
        return heading;
      }))), el("tbody", "", ...interfaces.map(interfaceRow))));
    } else {
      listMessage(table, "No local interfaces reported.");
    }
    container.replaceChildren(cards, el("h3", "system-subtitle", "Local network interfaces"), table);
  } catch (error) {
    if (request === systemRequest) listMessage(container, `Could not load system information. ${error.message}`, true);
  }
}

async function refreshOUI(event) {
  const control = event.currentTarget;
  control.disabled = true;
  try {
    const result = await api("/oui/refresh", "POST");
    toast("OUI table refreshed", `${numberFormat.format(result.entries)} entries`, "online");
    await loadSystem();
  } catch (error) {
    toast("Could not refresh the OUI table", error.message, "down");
  } finally {
    control.disabled = false;
  }
}

function renderSettings() {
  const form = $("#settings-form");
  const result = el("p", "message");
  result.setAttribute("role", "status");
  const save = el("button", "primary", "Save Settings");
  const test = button("Send Test Notification", "", async () => {
    setFormDisabled(form, true);
    message(result, "Sending test notification…");
    try {
      await api("/notify/test", "POST");
      message(result, "Test notification sent.");
    } catch (error) {
      message(result, `Could not send test notification. ${error.message}`, true);
    } finally {
      setFormDisabled(form, false);
    }
  });
  const renderSection = ([label, fields]) =>
    el("fieldset", "", el("legend", "", label),
      el("div", "field-grid", ...fields.map((definition) => field(definition, state.config))));
  const integrations = el("fieldset", "", el("legend", "", "Integrations"),
    el("div", "integration-groups", ...integrationSections.map(renderSection)));
  const fields = [...settingsSections, ...integrationSections].flatMap(([, definitions]) => definitions);
  form.replaceChildren(...settingsSections.map(renderSection), integrations, el("div", "actions", save, test), result);
  form.onsubmit = async (event) => {
    event.preventDefault();
    const updates = { ...state.config, ...readFields(form, fields) };
    for (const flag of ["hasPassword", ...Object.values(secretFlags)]) delete updates[flag];
    setFormDisabled(form, true);
    message(result, "Saving settings…");
    try {
      state.config = await api("/config", "PUT", updates);
      for (const [name] of fields) {
        const input = form.elements.namedItem(name);
        populateField(input.closest("label"), input, state.config);
      }
      message(result, "Settings saved.");
    } catch (error) {
      message(result, `Could not save settings. ${error.message}`, true);
    } finally {
      setFormDisabled(form, false);
    }
  };
  form.hidden = false;
}

async function loadSettings() {
  const status = $("#settings-message");
  message(status, "Loading settings…");
  try {
    state.config = await api("/config");
    renderSettings();
    message(status, "");
  } catch (error) {
    message(status, `Could not load settings. ${error.message}`, true);
  }
}

function refreshAfterScan() {
  loadDevices();
  if (state.view === "presence") loadHistory();
  if (state.view === "events") loadEvents();
}

function renderWAN(info) {
  const control = $("#wan-button");
  const checked = Boolean(date(info?.lastChecked));
  const status = !checked ? "unknown" : info.online ? "online" : "offline";
  control.dataset.status = status;
  $("#wan-label").textContent = `WAN ${info?.ip || dash}`;
  $("#wan-status").textContent = ` · ${checked ? status : "Awaiting first check"}. Check now.`;
}

async function loadWAN(check = false) {
  const request = ++wanRequest;
  const control = $("#wan-button");
  if (check) control.disabled = true;
  try {
    const info = check ? await api("/wan/check", "POST") : await api("/wan");
    if (request === wanRequest) renderWAN(info);
  } catch (error) {
    if (check) toast("Could not check WAN status", error.message, "down");
  } finally {
    if (check) control.disabled = false;
  }
}

async function startScan() {
  if (scanPosting || state.stats.scanRunning) return;
  scanPosting = true;
  renderScan();
  const completedAt = state.stats.lastScanAt;
  const scanCount = state.stats.scanCount;
  try {
    const result = await api("/scan", "POST");
    if (result?.started && completedAt === state.stats.lastScanAt && scanCount === state.stats.scanCount) {
      state.stats.scanRunning = true;
    }
    if (!result?.started) refreshAfterScan();
    await loadStats();
  } catch (error) {
    toast("Could not start scan", error.message, "down");
  } finally {
    scanPosting = false;
    renderScan();
  }
}

function onLiveEvent(event) {
  if (!event?.type) return;
  const [label, tone] = eventPresentation(event);
  toast(label, event.deviceName || event.mac || event.ip || "Network device", tone);
  state.liveEvents = mergeEvents([event, ...state.liveEvents], 200);
  if (matchesEvent(event)) state.events = mergeEvents([event, ...state.events], 200);
  if (state.view === "events") renderEvents($("#event-list"), state.events, 200);
  const drawer = state.drawer;
  if (drawer?.mac === event.mac) {
    drawer.events = mergeEvents([event, ...drawer.events], 50);
    if (drawer.eventList) renderEvents(drawer.eventList, drawer.events, 50);
  }
}

/** Closes the live event stream and cancels any pending reconnect. */
function stopLive() {
  clearTimeout(liveRetry);
  liveStream?.close();
  liveStream = null;
  const live = $("#live");
  live.dataset.connected = "false";
  live.lastElementChild.textContent = "Offline";
}

/**
 * Opens the /api/sse stream (authenticated by the session cookie). The browser retries dropped streams itself,
 * but gives up on an error status, so a closed stream re-checks auth and either asks for login or retries later.
 */
function connectLive() {
  if (liveStream) return;
  const stream = new EventSource("/api/sse");
  liveStream = stream;
  const live = $("#live");
  const setConnection = (connected) => {
    live.dataset.connected = String(connected);
    live.lastElementChild.textContent = connected ? "Live" : "Reconnecting";
  };
  stream.addEventListener("open", () => {
    if (live.dataset.connected === "false" && !$("#wan-button").disabled) loadWAN();
    setConnection(true);
    loadStats();
    refreshAfterScan();
  });
  stream.addEventListener("error", () => {
    setConnection(false);
    if (stream.readyState !== EventSource.CLOSED || liveStream !== stream) return;
    liveStream = null;
    api("/auth/status").then((status) => {
      if (status?.authRequired && !status.authenticated) requireLogin();
      else liveRetry = setTimeout(connectLive, 5000);
    }).catch(() => { liveRetry = setTimeout(connectLive, 5000); });
  });
  const handlers = {
    stats: (stats) => {
      statsRequest += 1;
      const completed = state.stats.scanRunning && !stats?.scanRunning;
      const advanced = state.stats.lastScanAt && stats?.lastScanAt !== state.stats.lastScanAt;
      setStats(stats);
      if (completed || advanced) refreshAfterScan();
    },
    event: onLiveEvent,
    wan: (info) => {
      wanRequest += 1;
      renderWAN(info);
    },
    scan_start: () => {
      statsRequest += 1;
      state.stats.scanRunning = true;
      renderScan();
    },
    scan_complete: () => {
      state.stats.scanRunning = false;
      renderScan();
      loadStats();
      refreshAfterScan();
    },
  };
  const dispatch = (name, message) => {
    try {
      const payload = JSON.parse(message.data);
      const event = name || payload?.event;
      if (Object.hasOwn(handlers, event)) handlers[event](payload?.event === event ? payload.data : payload);
    } catch {
      // Ignore malformed messages and keep the stream open.
    }
  };
  for (const name of Object.keys(handlers)) stream.addEventListener(name, (event) => dispatch(name, event));
  stream.addEventListener("message", (event) => dispatch(null, event));
}

/** Stops live updates and shows the modal login dialog (no-op if it is already open). */
function requireLogin() {
  const dialog = $("#login-dialog");
  if (dialog.open) return;
  stopLive();
  $("#logout-button").hidden = true;
  message($("#login-message"), "");
  dialog.showModal();
  $("#login-password").focus();
}

/** Posts the password to /api/login; on success closes the dialog and starts the dashboard. */
async function submitLogin(event) {
  event.preventDefault();
  const form = event.currentTarget;
  const input = $("#login-password");
  setFormDisabled(form, true);
  message($("#login-message"), "Signing in…");
  try {
    await api("/login", "POST", { password: input.value });
    input.value = "";
    $("#login-dialog").close();
    $("#logout-button").hidden = false;
    start();
  } catch (error) {
    message($("#login-message"), error.message, true);
  } finally {
    setFormDisabled(form, false);
    if ($("#login-dialog").open) input.focus();
  }
}

/** Clears the session cookie and reloads so no dashboard data stays on screen. */
async function logout() {
  try {
    await api("/logout", "POST");
  } finally {
    window.location.reload();
  }
}

/** Loads the dashboard data for the current view and connects the live stream. */
function start() {
  loadStats();
  loadWAN();
  selectView(state.view);
  connectLive();
}

/** Builds static UI controls and wires event handlers; runs once before any data loads. */
function initialize() {
  const loginDialog = $("#login-dialog");
  $("#login-form").addEventListener("submit", submitLogin);
  // The login modal cannot be dismissed with Escape while the API is locked.
  loginDialog.addEventListener("cancel", (event) => event.preventDefault());
  $("#logout-button").addEventListener("click", logout);
  $("#wan-button").addEventListener("click", () => loadWAN(true));
  $("#refresh-oui").addEventListener("click", refreshOUI);
  const addDialog = $("#add-device-dialog");
  const addForm = $("#add-device-form");
  $("#add-device-fields").append(...newDeviceFields.map((definition) => field(definition, {})));
  const mac = addForm.elements.mac;
  mac.required = true;
  mac.placeholder = "aa:bb:cc:dd:ee:ff";
  mac.spellcheck = false;
  $("#add-device").addEventListener("click", () => {
    addForm.reset();
    message($("#add-device-message"), "");
    addDialog.showModal();
    mac.focus();
  });
  $("#add-device-close").addEventListener("click", () => addDialog.close());
  addDialog.addEventListener("cancel", (event) => {
    if (mac.disabled) event.preventDefault();
  });
  addForm.addEventListener("submit", addDevice);
  const csvInput = $("#device-csv");
  $("#import-devices").addEventListener("click", () => csvInput.click());
  csvInput.addEventListener("change", importDevices);
  $("#select-devices").addEventListener("change", (event) => {
    state.selectedMACs = new Set(event.currentTarget.checked ? state.devices.map((device) => device.mac) : []);
    syncSelection();
  });
  $("#clear-selection").addEventListener("click", () => {
    state.selectedMACs.clear();
    syncSelection();
  });
  for (const control of all("#device-bulk [data-bulk]")) control.addEventListener("click", updateSelectedDevices);
  for (const [label, , filter, tone] of kpis) {
    const card = button("", "kpi", () => selectFilter(filter));
    card.dataset.filter = filter;
    card.append(el("span", `kpi-label ${tone}`, el("span", "dot"), label), el("span", "kpi-value", dash));
    $("#kpis").append(card);
  }
  const filters = [["All devices", "all"], ...kpis.slice(0, -1).map(([label, , filter]) => [label, filter]), ["Archived", "archived"]];
  for (const [label, filter] of filters) {
    const control = button(label, "", () => selectFilter(filter));
    control.dataset.filter = filter;
    $("#device-filters").append(control);
  }
  for (const tab of all(".tabs button")) tab.addEventListener("click", () => selectView(tab.dataset.view));
  for (const heading of all("th[data-sort]")) {
    const field = heading.dataset.sort;
    const label = heading.textContent;
    const control = button(label, "", () => {
      const descending = state.sort.field === field && !state.sort.descending;
      state.sort = { field, descending };
      for (const column of all("th[data-sort]")) {
        column.removeAttribute("aria-sort");
        column.firstElementChild.textContent = column.firstElementChild.dataset.label;
      }
      heading.setAttribute("aria-sort", descending ? "descending" : "ascending");
      control.textContent = `${label} ${descending ? "↓" : "↑"}`;
      renderDevices();
    });
    control.dataset.label = label;
    heading.replaceChildren(control);
    if (field === state.sort.field) {
      heading.setAttribute("aria-sort", "ascending");
      control.textContent = `${label} ↑`;
    }
  }
  for (const [type, [label]] of Object.entries(eventTypes)) {
    const option = el("option", "", label);
    option.value = type;
    $("#event-type").append(option);
  }
  $("#chart-legend").append(...Object.entries(statuses).map(([tone, label]) => statusIndicator(label, tone)));
  $("#event-filters").addEventListener("submit", (event) => {
    event.preventDefault();
    const fields = new FormData(event.currentTarget);
    state.eventFilters = { mac: normalizeMac(fields.get("mac")), type: fields.get("type") };
    state.events = [];
    listMessage($("#event-list"), "Loading events…");
    loadEvents();
  });
  $("#device-search").addEventListener("input", () => {
    devicesRequest += 1;
    clearTimeout(searchTimer);
    searchTimer = setTimeout(loadDevices, 200);
  });
  $("#scan-button").addEventListener("click", startScan);
  const drawer = $("#device-drawer");
  $("#drawer-close").addEventListener("click", () => drawer.close());
  drawer.addEventListener("click", (event) => {
    if (event.target === drawer && event.clientX < drawer.getBoundingClientRect().left) drawer.close();
  });
  drawer.addEventListener("close", () => {
    state.drawer = null;
    document.body.append($("#toasts"));
  });
  window.addEventListener("resize", () => {
    if (state.view === "presence" && state.history.length) renderHistory();
  });
  setInterval(() => {
    if (loginDialog.open) return;
    renderScan();
    if (state.stats.scanRunning || $("#live").dataset.connected !== "true") loadStats();
  }, 5000);
  updateFilters();
}

/** Initializes the UI, then either starts the dashboard or asks for the password first. */
async function boot() {
  initialize();
  try {
    const status = await api("/auth/status");
    $("#logout-button").hidden = !status?.authRequired;
    if (status?.authRequired && !status.authenticated) {
      requireLogin();
      return;
    }
  } catch {
    // Older servers lack /auth/status; any real auth failure still surfaces as a 401 below.
  }
  start();
}

boot();
