// The Rust test serves the app's bridge commands and drops the start response.
import assert from "node:assert/strict";
import { createInterface } from "node:readline";

setTimeout(() => {
  console.error("Timed out waiting for the start/refusal test bridge");
  process.exit(1);
}, 10000).unref();

const messages = createInterface({ input: process.stdin })[Symbol.asyncIterator]();
const nodes = new Map();
globalThis.document = {
  getElementById(id) {
    if (!nodes.has(id)) {
      nodes.set(id, {
        classList: { toggle() {}, add() {}, remove() {} },
        addEventListener(event, handler) { this[event] = handler; },
      });
    }
    return nodes.get(id);
  },
};
const snapshot = {
  snapshot_seq: 1, traffic_light: "gray", ipc_connected: true,
  status: { state: "STOPPED", active_member: "test" }, env_state: "clean",
};
Object.defineProperty(globalThis, "navigator", { value: { platform: "" }, configurable: true });
let clicked = false;
async function invoke(cmd, args) {
  if (!clicked) return snapshot;
  console.log(JSON.stringify({ cmd, args }));
  const { value, done } = await messages.next();
  assert.equal(done, false);
  if (value === "lost") throw new Error("IPC response not delivered");
  assert.equal(value, "snapshot");
  return snapshot;
}
globalThis.window = { __TAURI__: { core: { invoke } } };
await import("../frontend/main.js");
await new Promise(resolve => setImmediate(resolve));
clicked = true;
await nodes.get("primary-switch-btn").click();
assert.match(nodes.get("action-feedback").textContent, /not delivered/);
process.stdin.destroy();
