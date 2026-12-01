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
  validatePersonalYamlLength,
  validateTeamKeyFileMeta,
} from "../frontend/state.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const frontendDir = path.resolve(__dirname, "..", "frontend");

test("frontend UI assets never expose internal proxy terminology and use 新加坡固定出口", () => {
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
    if (content.includes("新加坡固定出口")) {
      sawSgCopy = true;
    }
  }
  assert.equal(sawSgCopy, true);
});

test("bytesToBase64 and file validation helpers enforce limits", () => {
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
});

test("describeTrafficLightView handles green, yellow, red, and gray states accurately", () => {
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
