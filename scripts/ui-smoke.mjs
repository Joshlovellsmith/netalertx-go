import { spawn } from "node:child_process";
import { constants } from "node:fs";
import { access, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { get } from "node:http";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";

const host = "127.0.0.1";
const timeout = 10_000;
const children = [];
const pageErrors = [];
const interrupted = new AbortController();

async function freePort() {
  const server = createServer();
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, host, resolve);
  });
  const { port } = server.address();
  await new Promise((resolve, reject) => {
    server.close((error) => error ? reject(error) : resolve());
  });
  return port;
}

function start(name, command, args, options = {}) {
  const process = spawn(command, args, { ...options, stdio: ["ignore", "ignore", "pipe"] });
  const child = { name, process, stderr: "", failure: null };
  process.stderr.setEncoding("utf8");
  process.stderr.on("data", (chunk) => {
    child.stderr = (child.stderr + chunk).slice(-8000);
  });
  child.done = new Promise((resolve) => {
    process.once("error", (error) => { child.failure = error.message; });
    process.once("close", (code, signal) => {
      child.failure ??= `exited with ${signal ?? `code ${code}`}`;
      resolve();
    });
  });
  children.push(child);
  return child;
}

async function stop({ process, done }) {
  if (!process.pid || process.exitCode !== null || process.signalCode !== null) return;
  process.kill("SIGTERM");
  await Promise.race([done, delay(6000, undefined, { ref: false })]);
  if (process.exitCode === null && process.signalCode === null) {
    process.kill("SIGKILL");
    await done;
  }
}

function healthIsReady(url) {
  return new Promise((resolve) => {
    const request = get(`${url}/api/health`, { signal: AbortSignal.timeout(1000) }, (response) => {
      response.resume();
      resolve(response.statusCode === 200);
    });
    request.once("error", () => resolve(false));
  });
}

function checkErrors() {
  interrupted.signal.throwIfAborted();
  for (const child of children) {
    if (child.failure) throw new Error(`${child.name} ${child.failure}`);
  }
  if (pageErrors.length) throw new Error(pageErrors.join("\n"));
}

async function waitFor(description, probe) {
  const deadline = Date.now() + timeout;
  while (Date.now() < deadline) {
    checkErrors();
    const result = await probe();
    checkErrors();
    if (result) return result;
    await delay(75);
  }
  throw new Error(`Timed out waiting for ${description}`);
}

async function attach(socket) {
  const pending = new Map();
  let nextId = 0;

  socket.addEventListener("message", ({ data }) => {
    const { id, method, params, error, result } = JSON.parse(data);
    const complete = pending.get(id);
    if (complete) {
      complete(error && new Error(error.message), result);
    } else if (method === "Runtime.exceptionThrown") {
      const details = params.exceptionDetails;
      pageErrors.push(details.exception?.description ?? details.text);
    } else if (method === "Runtime.consoleAPICalled" && params.type === "error") {
      const args = params.args.map((arg) => arg.value ?? arg.description ?? arg.type);
      pageErrors.push(`console.error: ${args.join(" ")}`);
    }
  });
  socket.addEventListener("close", () => {
    for (const complete of pending.values()) complete(new Error("Chromium DevTools disconnected"));
  });
  await waitFor("Chromium DevTools connection", () => {
    if (socket.readyState === WebSocket.CLOSED) throw new Error("Chromium DevTools connection failed");
    return socket.readyState === WebSocket.OPEN;
  });

  return (method, params) => new Promise((resolve, reject) => {
    if (socket.readyState !== WebSocket.OPEN) {
      reject(new Error("Chromium DevTools disconnected"));
      return;
    }
    const id = ++nextId;
    const timer = setTimeout(() => complete(new Error(`Timed out running ${method}`)), timeout);
    function complete(error, result) {
      clearTimeout(timer);
      pending.delete(id);
      if (error) reject(error);
      else resolve(result);
    }
    pending.set(id, complete);
    socket.send(JSON.stringify({ id, method, params }));
  });
}

async function smoke(url, cdp) {
  async function evaluate(expression) {
    const { result, exceptionDetails } = await cdp("Runtime.evaluate", { expression, returnByValue: true });
    if (exceptionDetails) {
      throw new Error(exceptionDetails.exception?.description ?? exceptionDetails.text);
    }
    return result.value;
  }

  await cdp("Runtime.enable");
  const navigation = await cdp("Page.navigate", { url });
  if (navigation.errorText) throw new Error(`Dashboard navigation failed: ${navigation.errorText}`);
  await waitFor("the dashboard title, navigation, KPIs and device data", () => evaluate(`
    document.title === "NetAlertX-Go" &&
    document.querySelector('.tabs [data-view="devices"][aria-current="page"]') &&
    !!document.querySelector("#kpis > *") &&
    !!document.querySelector("#device-count")?.textContent.trim()
  `));

  const tabs = [
    ["events", "#event-list > *"],
    ["presence", "#chart > *"],
    ["system", "#system-content .metrics"],
    ["settings", "#settings-form:not([hidden]) input"],
  ];
  for (const [view, content] of tabs) {
    await evaluate(`document.querySelector('.tabs [data-view="${view}"]').click()`);
    await waitFor(`the ${view} tab and its data`, async () => {
      const state = await evaluate(`({
        ready: document.querySelector('.tabs [data-view="${view}"]')?.getAttribute("aria-current") === "page" &&
          !!document.querySelector("#${view}:not([hidden])") &&
          !!document.querySelector(${JSON.stringify(content)}),
        error: document.querySelector("#${view} .error:not([hidden])")?.textContent,
      })`);
      if (state.error) throw new Error(state.error);
      return state.ready;
    });
  }
  checkErrors();
}

let tempDir;
let socket;
let app;
let browser;
for (const signal of ["SIGINT", "SIGTERM"]) {
  process.once(signal, () => interrupted.abort(new Error(`Interrupted by ${signal}`)));
}
try {
  const systemChromium = "/usr/local/bin/chromium";
  const chromium = await access(systemChromium, constants.X_OK).then(() => systemChromium, () => "chromium");
  const port = await freePort();
  const url = `http://${host}:${port}`;
  tempDir = await mkdtemp(join(tmpdir(), "netalertx-smoke-"));
  await writeFile(join(tempDir, "config.json"), JSON.stringify({
    activeSweep: false,
    useArpScan: false,
    enableMDNS: false,
    enableNBNS: false,
    enableDNS: false,
  }));
  app = start("NetAlertX", "./bin/netalertx", ["-listen", host, "-port", String(port)], {
    env: { ...process.env, NETALERTX_DATA: tempDir, NETALERTX_DB: join(tempDir, "netalertx.db") },
  });
  await waitFor(`${url}/api/health to return 200`, () => healthIsReady(url));

  const profile = join(tempDir, "chromium");
  browser = start("Chromium", chromium, [
    "--headless", "--remote-debugging-port=0", "--no-sandbox", "--disable-background-networking",
    `--remote-debugging-address=${host}`, `--user-data-dir=${profile}`, "about:blank",
  ]);
  const debugPort = await waitFor("Chromium's DevTools port", async () => {
    try {
      return Number.parseInt(await readFile(join(profile, "DevToolsActivePort"), "utf8"), 10);
    } catch (error) {
      if (error.code !== "ENOENT") throw error;
      return false;
    }
  });
  const response = await fetch(`http://${host}:${debugPort}/json/list`, { signal: AbortSignal.timeout(timeout) });
  if (!response.ok) throw new Error(`Chromium target discovery returned HTTP ${response.status}`);
  const targets = await response.json();
  const target = targets.find((target) => target.type === "page" && target.url === "about:blank");
  if (!target?.webSocketDebuggerUrl) throw new Error("Chromium did not expose the blank page for debugging");
  socket = new WebSocket(target.webSocketDebuggerUrl);
  await smoke(url, await attach(socket));
} catch (error) {
  process.exitCode = 1;
  console.error(`UI smoke failed: ${error.message}`);
  for (const child of children) {
    if (child.stderr) console.error(`${child.name} stderr:\n${child.stderr.trim()}`);
  }
} finally {
  socket?.close();
  try {
    // Close Chromium's live event stream before stopping the HTTP server.
    if (browser) await stop(browser);
  } finally {
    try {
      if (app) await stop(app);
    } finally {
      if (tempDir) await rm(tempDir, { recursive: true, force: true });
    }
  }
}
if (!process.exitCode) console.log("UI smoke passed: dashboard, Events, Presence, System and Settings rendered without JavaScript errors.");
