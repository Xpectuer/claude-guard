import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { setImmediate } from "node:timers/promises";
import { runInNewContext } from "node:vm";

const script = readFileSync(new URL("./frontend-usermode/main.js", import.meta.url), "utf8");

function page() {
  const elements = new Map();
  const timers = new Map();
  const listeners = new Map();
  const requests = [];
  let wall = 1000;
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
    async reply(deadline, observedAt = 1000) {
      requests.shift()({
        chrome: {light: "green", label: "已验证"}, chrome_expires_at_ms: deadline,
        cli: {light: "green", label: "已验证"}, cli_expires_at_ms: deadline + 10,
        observed_at_ms: observedAt,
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
