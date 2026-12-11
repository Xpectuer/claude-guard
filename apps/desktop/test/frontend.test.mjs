import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  bytesToBase64,
  describeTrafficLightView,
  formatDnsProfileLabel,
  MAX_PERSONAL_YAML_BYTES,
  MAX_TEAMKEY_FILE_BYTES,
  sanitizeProxyGroupsForDisplay,
  shouldAcceptSnapshot,
  validatePersonalYamlLength,
  validateSubscriptionUrl,
  validateTeamKeyFileMeta,
} from "../frontend/state.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const desktopDir = path.resolve(__dirname, "..");
const frontendDir = path.join(desktopDir, "frontend");
const tauriConfPath = path.join(desktopDir, "src-tauri", "tauri.conf.json");

test("frontend UI assets never expose internal proxy terminology and match SPEC 4-block order + CSP", () => {
  const forbidden = ["dmit", "clash", "mihomo", "sing-box", "vless", "reality", "team-claude-exit"];
  let sawSgCopy = false;

  for (const file of fs.readdirSync(frontendDir)) {
    const content = fs.readFileSync(path.join(frontendDir, file), "utf8");
    const lower = content.toLowerCase();
    for (const term of forbidden) {
      assert.equal(
        lower.includes(term),
        false,
        `forbidden term "${term}" leaked in frontend/${file}`
      );
    }
    assert.equal(
      /\sstyle\s*=|<style[\s>]/i.test(content),
      false,
      `inline style found in frontend/${file}, violating strict style-src 'self' CSP`
    );
    if (content.includes("新加坡固定出口")) {
      sawSgCopy = true;
    }
  }
  assert.equal(sawSgCopy, true);

  // Verify SPEC Section 7 four-block layout ordering and subscription URL input presence
  const html = fs.readFileSync(path.join(frontendDir, "index.html"), "utf8");
  const idxStatus = html.indexOf("id=\"status-section\"");
  const idxWorkspace = html.indexOf("id=\"workspace-section\"");
  const idxDaily = html.indexOf("id=\"daily-section\"");
  const idxFooter = html.indexOf("id=\"footer-section\"");
  assert.ok(idxStatus > 0 && idxStatus < idxWorkspace && idxWorkspace < idxDaily && idxDaily < idxFooter);
  assert.ok(html.includes("id=\"sub-url-input\""));
  assert.ok(html.includes("id=\"sync-sub-btn\""));

  // Verify tightened CSP in tauri.conf.json
  const conf = JSON.parse(fs.readFileSync(tauriConfPath, "utf8"));
  const csp = conf.app.security.csp;
  assert.equal(csp.includes("unsafe-inline"), false);
  assert.ok(csp.includes("object-src 'none'"));
  assert.ok(csp.includes("base-uri 'none'"));
  assert.ok(csp.includes("form-action 'none'"));
});

test("bytesToBase64, file validation, subscription URL validation, and snapshot ordering enforce limits", () => {
  assert.equal(bytesToBase64(new Uint8Array([72, 105, 33])), "SGkh");
  assert.equal(validateTeamKeyFileMeta("member.teamkey", 512).ok, true);
  assert.equal(validateTeamKeyFileMeta("member.teamkey", 0).ok, false);
  assert.equal(
    validateTeamKeyFileMeta("member.teamkey", MAX_TEAMKEY_FILE_BYTES + 1).ok,
    false
  );

  assert.equal(validatePersonalYamlLength("proxies: []\n").ok, true);
  assert.equal(
    validatePersonalYamlLength("x".repeat(MAX_PERSONAL_YAML_BYTES + 1)).ok,
    false
  );

  assert.equal(validateSubscriptionUrl("").ok, false);
  assert.equal(validateSubscriptionUrl("file:///etc/passwd").ok, false);
  assert.equal(validateSubscriptionUrl("https://u:p@example.com/sub").ok, false);
  assert.equal(validateSubscriptionUrl("https://example.com/sub?token=abc").ok, true);

  // Out-of-order stale snapshot MUST be dropped!
  assert.equal(shouldAcceptSnapshot(10, 5), true);
  assert.equal(shouldAcceptSnapshot(10, 10), true);
  assert.equal(shouldAcceptSnapshot(4, 10), false);
});

test("describeTrafficLightView handles green, yellow, red, gray, and unknown env states accurately", () => {
  const green = describeTrafficLightView({
    ipc_connected: true,
    traffic_light: "green",
    orphan_unconfirmed: false,
    early_launch: { needs_restart: false },
    status: {
      state: "READY",
      active_member: "member-01",
      expected_exit_ip: "198.51.100.95",
      tun_interface_confirmed: true,
      killswitch_active: false,
      stop_unconfirmed: false,
    },
  });
  assert.equal(green.light, "green");
  assert.match(green.headline, /新加坡固定出口/);
  assert.equal(green.primaryAction, "stop");

  const yellowConnecting = describeTrafficLightView({
    ipc_connected: true,
    traffic_light: "yellow",
    orphan_unconfirmed: false,
    early_launch: { needs_restart: false },
    status: {
      state: "VERIFYING",
      active_member: "member-01",
    },
  });
  assert.equal(yellowConnecting.light, "yellow");
  assert.equal(yellowConnecting.primaryAction, "stop");

  const yellowEnvUnknown = describeTrafficLightView({
    ipc_connected: true,
    traffic_light: "yellow",
    env_state: "unknown",
    env_inspect_error: "timeout",
    orphan_unconfirmed: false,
    early_launch: { needs_restart: false },
    status: {
      state: "READY",
      active_member: "member-01",
    },
  });
  assert.equal(yellowEnvUnknown.light, "yellow");
  assert.match(yellowEnvUnknown.headline, /环境检查未确认/);

  const redOrphan = describeTrafficLightView({
    ipc_connected: true,
    traffic_light: "red",
    orphan_unconfirmed: true,
    early_launch: { needs_restart: false },
    status: {
      state: "ALERT",
      active_member: "member-01",
      stop_unconfirmed: true,
      killswitch_active: false,
    },
  });
  assert.equal(redOrphan.light, "red");
  assert.match(redOrphan.subline, /orphan_unconfirmed=true/);
  assert.equal(redOrphan.primaryAction, "force_stop");

  const grayReadyToStart = describeTrafficLightView({
    ipc_connected: true,
    traffic_light: "gray",
    orphan_unconfirmed: false,
    early_launch: { needs_restart: false },
    status: {
      state: "STOPPED",
      active_member: "member-01",
    },
  });
  assert.equal(grayReadyToStart.light, "gray");
  assert.equal(grayReadyToStart.primaryAction, "start");
  assert.equal(grayReadyToStart.primaryDisabled, false);
});

test("Kill-Switch distinguishes verified network blocking from an app-only lock", () => {
  const describe = (status) => describeTrafficLightView({
    ipc_connected: true,
    traffic_light: "red",
    status: { state: "ALERT", killswitch_active: true, ...status },
  });
  const confirmed = describe({
    process_alive: true,
    tun_interface_confirmed: true,
    killswitch_network_blocking: true,
  });
  assert.equal(confirmed.headline, "安全阻断生效中");
  assert.match(confirmed.subline, /虚拟网卡正在拦截 Claude 流量/);
  assert.equal(confirmed.canStart, false);

  for (const status of [
    { process_alive: false, tun_interface_confirmed: false, killswitch_network_blocking: false },
    { process_alive: true, tun_interface_confirmed: true },
    { process_alive: true, tun_interface_confirmed: false },
    { process_alive: true, tun_interface_confirmed: true, killswitch_network_blocking: "true" },
    { process_alive: true, tun_interface_confirmed: true, killswitch_network_blocking: false },
  ]) {
    const view = describe(status);
    assert.equal(view.light, "red");
    assert.equal(view.headline, "安全告警已锁定");
    assert.match(view.subline, /网络阻断未确认，不可依赖；本应用已禁止启动 Claude/);
    assert.doesNotMatch(view.subline, /正在拦截|未拦截流量/);
    assert.equal(view.primaryLabel, "停止并重置专线");
    assert.equal(view.canStart, false);
  }
});

test("sanitizeProxyGroupsForDisplay removes internal groups and formats DNS labels", () => {
  const cleaned = sanitizeProxyGroupsForDisplay([
    { name: "TEAM-CLAUDE-EXIT", type: "Selector", now: "TEAM-CLAUDE-EXIT", all: ["TEAM-CLAUDE-EXIT"] },
    { name: "GLOBAL", type: "Selector", now: "DIRECT", all: ["DIRECT"] },
    { name: "日常节点", type: "Selector", now: "HK-01", all: ["HK-01", "TEAM-CLAUDE-EXIT", "JP-02"] },
  ]);
  assert.deepEqual(cleaned, [
    { name: "日常节点", type: "Selector", now: "HK-01", all: ["HK-01", "JP-02"] },
  ]);
  assert.equal(formatDnsProfileLabel("cn"), "国内分流兼容模式");
  assert.equal(formatDnsProfileLabel("global"), "海外直连模式");
});

test("entry display retains fresh proof but never promotes Desktop or expired evidence", async () => {
  const {describeEntry} = await import("../frontend/state.js");
  const r={entry:"chrome",valid:true,outcome:"no_result",last_success_ms:1,expires_ms:15001};
  assert.equal(describeEntry(r,5001).state,"已验证");
  assert.match(describeEntry(r,15001).state,/当前不受保护/);
  assert.match(describeEntry({...r,valid:false,outcome:"wrong_exit"},5001).state,/当前不受保护/);
  for(const pac of ["reachable","failed","inactive","unobserved"]) {
    assert.match(describeEntry({...r,entry:"desktop",pac},5001).state,/当前不受保护/);
  }
  assert.equal(describeEntry({entry:"desktop",pac:"failed",bypass:true},5001).state,"已观察到旁路");
});

test("拒绝后按钮显示服务指引，快照刷新只读，刷新失败保留指引", async (t) => {
  const nodes = new Map();
  const document = {
    getElementById(id) {
      if (!nodes.has(id)) nodes.set(id, {
        classList: { toggle() {}, add() {}, remove() {} },
        addEventListener(event, handler) { this[event] = handler; },
      });
      return nodes.get(id);
    },
  };
  const calls = [];
  const snapshot = { snapshot_seq: 1, traffic_light: "gray", ipc_connected: true,
    status: { state: "STOPPED", active_member: "测试" }, env_state: "clean" };
  const instructions = [
    "请在 FlClash 中关闭 TUN，然后回到 Claude Guard 重试。",
    "请在 FlClash 中将 DNS 增强模式从 fake-ip 改为 redir-host，应用更改后回到 Claude Guard 重试。",
  ];
  let instruction = instructions[0];
  let reply;
  const invoke = async (cmd, args) => {
    calls.push([cmd, args]);
    if (cmd === "start_tunnel") {
      if (reply instanceof Error) throw reply;
      if (reply !== undefined) return reply;
      throw { mode_refusal: instruction };
    }
    if (cmd === "get_snapshot" && args.observeOnly) throw new Error("刷新失败");
    if (cmd === "get_snapshot") return snapshot;
  };
  for (const [name, value] of Object.entries({document, window: {__TAURI__: {core: {invoke}}}, navigator: {platform:""}})) {
    const prior = Object.getOwnPropertyDescriptor(globalThis,name);
    Object.defineProperty(globalThis,name,{configurable:true,value});
    t.after(() => prior ? Object.defineProperty(globalThis,name,prior) : delete globalThis[name]);
  }
  await import("../frontend/main.js");
  await new Promise(resolve => setImmediate(resolve));
  for (instruction of [...instructions,instructions.join(" "), "无法确认 FlClash 当前生效模式，请确认设置已应用后重试。"]) {
    calls.length = 0;
    await nodes.get("primary-switch-btn").click();
    assert.deepEqual(calls, [["start_tunnel",{}],["get_snapshot",{observeOnly:true}]]);
    assert.equal(nodes.get("action-feedback").textContent,instruction);
  }
  for (reply of [new Error("IPC response lost"), {ok:false}, {}, null]) {
    calls.length = 0;
    await nodes.get("primary-switch-btn").click();
    assert.deepEqual(calls, [["start_tunnel",{}],["get_snapshot",{observeOnly:true}]]);
  }
});
