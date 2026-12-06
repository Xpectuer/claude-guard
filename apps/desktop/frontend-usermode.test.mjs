import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { setImmediate } from "node:timers/promises";
import { runInNewContext } from "node:vm";

const script = readFileSync(new URL("./frontend-usermode/main.js", import.meta.url), "utf8");

function page(initialWall = 1000) {
  const elements = new Map();
  const timers = new Map();
  const listeners = new Map();
  const requests = [];
  let wall = initialWall;
  let mono = 0;
  let sequence = 0;
  const element = (id) => {
    if (!elements.has(id)) {
      const label = {};
      elements.set(id, {dataset: {}, querySelector: () => label});
    }
    return elements.get(id);
  };
  const subscribe = (name, callback) => {
    if (!listeners.has(name)) listeners.set(name, []);
    listeners.get(name).push(callback);
  };
  runInNewContext(script, {
    Date: { now: () => wall },
    performance: { now: () => mono },
    document: { getElementById: element, addEventListener: subscribe },
    window: {
      __TAURI__: { core: { invoke: () => new Promise(resolve => requests.push(resolve)) } },
      clearTimeout: (timer) => timers.delete(timer),
      setTimeout: (callback, delay) => {
        timers.set(++sequence, { callback, due: mono + delay });
        return sequence;
      },
      addEventListener: subscribe,
    },
  });
  return {
    label: (id) => element(id).querySelector(".label").textContent,
    light: (id) => element(id).dataset.light,
    async reply(deadline, observedAt = 1000, changes = {}) {
      requests.shift()({
        chrome: {light: "green", label: "已验证"}, chrome_expires_at_ms: deadline,
        cli: {light: "green", label: "已验证"}, cli_expires_at_ms: deadline + 10,
        observed_at_ms: observedAt, chrome_proof_id: "chrome:1", cli_proof_id: "cli:1",
        max_proof_lifetime_ms: 15000, ...changes,
      });
      await setImmediate();
    },
    advance(ms, wallMs = ms, runTimers = true) {
      mono += ms;
      wall += wallMs;
      if (runTimers) {
        for (const [id, timer] of [...timers]) {
          if (timer.due <= mono && timers.delete(id)) timer.callback();
        }
      }
    },
    visible: () => listeners.get("visibilitychange").forEach(callback => callback()),
  };
}

test("last snapshot just before expiry loses verified status without another IPC reply", async () => {
  const ui = page();
  await ui.reply(1001);
  assert.equal(ui.label("chrome"), "已验证");
  assert.equal(ui.light("chrome"), "green");
  ui.advance(1);
  assert.equal(ui.label("chrome"), "未验证");
  assert.equal(ui.light("chrome"), "red");
  assert.equal(ui.light("cli"), "green");
  assert.equal(ui.label("cli"), "已验证");
  ui.advance(10);
  assert.equal(ui.label("cli"), "未验证");
});

test("a snapshot received at its deadline does not render verified", async () => {
  const ui = page();
  ui.advance(5);
  await ui.reply(1005);
  assert.equal(ui.label("chrome"), "未验证");
  assert.equal(ui.label("cli"), "已验证");
});

test("a delayed snapshot cannot restore an expired proof after a wall-clock rollback", async () => {
  const ui = page();
  ui.advance(10, -20);
  await ui.reply(1010);
  assert.equal(ui.label("chrome"), "未验证");
});

test("a resumed page revokes proof after a buffered timer and a wall-clock rollback", async () => {
  const ui = page();
  await ui.reply(1010);
  ui.advance(10, -20, false);
  ui.visible();
  assert.equal(ui.label("chrome"), "未验证");
});

test("rollback and a second snapshot cannot postpone the same CLI proof", async () => {
  const ui = page();
  await ui.reply(16000, 1000, {cli_expires_at_ms: 16000});
  ui.advance(1000, -10000);
  // The gate has 14 seconds left. The next IPC request never answers.
  await ui.reply(5000, -9000, {cli_expires_at_ms: 5000});
  ui.advance(14001);
  assert.equal(ui.light("cli"), "red");
  assert.equal(ui.light("chrome"), "red");
});

test("an earlier conservative deadline survives a faster repeated reply", async () => {
  const ui = page();
  ui.advance(500);
  await ui.reply(16000, 1500, {cli_expires_at_ms: 16000});
  ui.advance(1000, -10000);
  await ui.reply(5000, -8500, {cli_expires_at_ms: 5000});
  ui.advance(13001);
  assert.equal(ui.light("cli"), "red");
  // A fresh matched CLI round can renew without reviving Chrome's old proof.
  await ui.reply(8000, 4501, {cli_expires_at_ms: 19000, cli_proof_id: "cli:2"});
  assert.equal(ui.light("cli"), "green");
  assert.equal(ui.light("chrome"), "red");
});

test("first sight of an existing CLI proof after rollback deducts IPC return delay", async () => {
  const ui = page();
  ui.advance(400, -10000);
  // At sampling, only 900 ms of the actual monotonic gate lifetime remains.
  await ui.reply(-8100, -9000, {cli_expires_at_ms: -8100});
  assert.equal(ui.light("cli"), "green");
  ui.advance(501);
  assert.equal(ui.light("cli"), "red");
});

test("late first Chrome proof goes red by source time 15000 while later IPC hangs", async () => {
  const ui = page(100000);
  await ui.reply(null, 100000, {chrome: {light: "yellow", label: "等待放行"}, cli: {light: "gray", label: "未启动"}});
  ui.advance(1000, -10000);
  // Source issued at 100000 with UTC expiry 115000. At uptime 1000,
  // native snapshot caps its wall projection at 90000 + 14000.
  await ui.reply(104000, 90000, {cli_expires_at_ms: 105000});
  assert.equal(ui.light("chrome"), "green");
  ui.advance(13999);
  assert.equal(ui.light("chrome"), "green");
  ui.advance(1);
  assert.equal(ui.light("chrome"), "red");
  assert.equal(ui.light("cli"), "green");
  ui.advance(1);
  assert.equal(ui.light("chrome"), "red");
  await ui.reply(119001, 104001, {chrome_proof_id: "chrome:2", cli: {light: "red", label: "未验证"}});
  assert.equal(ui.light("chrome"), "green");
  assert.equal(ui.light("cli"), "red");
});

test("first Chrome reply arriving after its source deadline never lights green", async () => {
  const ui = page(100000);
  await ui.reply(null, 100000, {chrome: {light: "yellow", label: "等待放行"}, cli: {light: "gray", label: "未启动"}});
  ui.advance(1000, -10000);
  ui.advance(14001);
  await ui.reply(104000, 90000);
  assert.equal(ui.light("chrome"), "red");
});
