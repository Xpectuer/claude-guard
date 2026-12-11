import {
  bytesToBase64,
  describeTrafficLightView,
  describeEntry,
  formatDnsProfileLabel,
  sanitizeProxyGroupsForDisplay,
  shouldAcceptSnapshot,
  validatePersonalYamlLength,
  validateSubscriptionUrl,
  validateTeamKeyFileMeta,
} from "./state.js";

function getTauriCore() {
  return window.__TAURI__ && window.__TAURI__.core ? window.__TAURI__.core : null;
}

function getTauriEvent() {
  return window.__TAURI__ && window.__TAURI__.event ? window.__TAURI__.event : null;
}

async function invokeCmd(cmd, args = {}) {
  const core = getTauriCore();
  if (!core) {
    throw new Error("Tauri 运行环境未就绪");
  }
  return core.invoke(cmd, args);
}

const el = {
  trafficLight: document.getElementById("traffic-light"),
  headline: document.getElementById("status-headline"),
  subline: document.getElementById("status-subline"),
  primaryBtn: document.getElementById("primary-switch-btn"),
  statusFlags: document.getElementById("status-flags"),
  alertsList: document.getElementById("alerts-list"),
  memberMeta: document.getElementById("member-meta"),
  teamkeyInput: document.getElementById("teamkey-input"),
  teamkeyLabel: document.getElementById("teamkey-label"),
  teamkeyFeedback: document.getElementById("teamkey-feedback"),
  subBadge: document.getElementById("sub-status-badge"),
  subUrlInput: document.getElementById("sub-url-input"),
  syncSubBtn: document.getElementById("sync-sub-btn"),
  yamlInput: document.getElementById("personal-yaml-input"),
  yamlFileInput: document.getElementById("yaml-file-input"),
  clearSubBtn: document.getElementById("clear-sub-btn"),
  applySubBtn: document.getElementById("apply-sub-btn"),
  subFeedback: document.getElementById("sub-feedback"),
  proxySelectorBox: document.getElementById("proxy-selector-box"),
  proxyGroups: document.getElementById("proxy-groups"),
  launchChromeBtn: document.getElementById("launch-chrome-btn"),
  launchClaudeBtn: document.getElementById("launch-claude-btn"),
  claudeInstallHint: document.getElementById("claude-install-hint"),
  disableProxyBtn: document.getElementById("disable-proxy-btn"),
  copyDiagBtn: document.getElementById("copy-diag-btn"),
  actionFeedback: document.getElementById("action-feedback"),
  exitModal: document.getElementById("exit-modal"),
  exitModalMsg: document.getElementById("exit-modal-message"),
  exitModalList: document.getElementById("exit-modal-list"),
  exitModalError: document.getElementById("exit-modal-error"),
  exitCancelBtn: document.getElementById("exit-cancel-btn"),
  exitConfirmBtn: document.getElementById("exit-confirm-btn"),
};

let currentSnapshot = null;
let lastSnapshotSeq = 0;
let currentExitPrompt = null;
let primaryBusy = false;
let syncBusy = false;

function showFeedback(node, msg, isError = false) {
  if (!msg) {
    node.hidden = true;
    node.textContent = "";
    node.classList.remove("error");
    return;
  }
  node.hidden = false;
  node.textContent = msg;
  node.classList.toggle("error", isError);
}

function renderFlags(snapshot) {
  const st = snapshot.status;
  if (!st) {
    el.statusFlags.hidden = true;
    el.statusFlags.innerHTML = "";
    return;
  }

  const chips = [];
  if (st.state !== "STOPPED") {
    chips.push({
      text: `tun_interface_confirmed=${st.tun_interface_confirmed}`,
      ok: Boolean(st.tun_interface_confirmed),
    });
  }
  if (st.killswitch_active) {
    chips.push({ text: "killswitch_active=true", ok: false });
  }
  if (snapshot.orphan_unconfirmed) {
    chips.push({ text: "orphan_unconfirmed=true", ok: false });
  } else if (st.stop_unconfirmed) {
    chips.push({ text: "stop_unconfirmed=true", ok: false });
  }
  if (snapshot.env_state === "unknown") {
    chips.push({ text: "env_state=unknown", ok: false });
  }

  el.statusFlags.innerHTML = "";
  if (chips.length === 0) {
    el.statusFlags.hidden = true;
    return;
  }

  el.statusFlags.hidden = false;
  for (const c of chips) {
    const span = document.createElement("span");
    span.className = c.ok ? "flag-chip ok" : "flag-chip";
    span.textContent = c.text;
    el.statusFlags.appendChild(span);
  }
}

function labelForAlertAction(action) {
  switch (action) {
    case "stop_force":
      return "强制停止确认";
    case "stop_reset":
      return "停止并重置专线";
    case "disable_proxy":
      return "一键关闭系统代理";
    case "stop_legacy":
      return "停止旧版遗留进程";
    case "restart_claude":
      return "重启 Claude 桌面端";
    default:
      return "处理";
  }
}

function renderAlerts(snapshot) {
  const alerts = Array.isArray(snapshot.alerts) ? snapshot.alerts : [];
  el.alertsList.innerHTML = "";
  if (alerts.length === 0) {
    el.alertsList.hidden = true;
    return;
  }

  el.alertsList.hidden = false;
  for (const item of alerts) {
    const box = document.createElement("div");
    const isWarn =
      item.code === "early_claude_restart" || item.code === "env_inspect_failed" ||
      item.code === "initial_probe_retry";
    box.className = isWarn ? "alert-box warn" : "alert-box";

    const title = document.createElement("div");
    title.className = "alert-title";
    title.textContent = item.title;
    box.appendChild(title);

    const detail = document.createElement("div");
    detail.className = "alert-detail";
    detail.textContent = item.detail;
    box.appendChild(detail);

    if (item.action) {
      const actionRow = document.createElement("div");
      actionRow.className = "alert-action-row";
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn btn-sm btn-secondary";
      btn.textContent = labelForAlertAction(item.action);
      if (item.action === "restart_claude" && !snapshot.ready_for_restart) {
        btn.disabled = true;
      }
      btn.addEventListener("click", () => handleAlertAction(item.action));
      actionRow.appendChild(btn);
      box.appendChild(actionRow);
    }

    el.alertsList.appendChild(box);
  }
}

async function handleAlertAction(action) {
  showFeedback(el.actionFeedback, "");
  try {
    if (action === "stop_force") {
      await invokeCmd("stop_tunnel", { force: true });
      showFeedback(el.actionFeedback, "已确认停止后台核心进程");
    } else if (action === "stop_reset") {
      await invokeCmd("stop_tunnel", { force: false });
      showFeedback(el.actionFeedback, "已重置专线状态，可重新开启新加坡固定出口");
    } else if (action === "disable_proxy") {
      const msg = await invokeCmd("disable_system_proxy");
      showFeedback(el.actionFeedback, msg);
    } else if (action === "stop_legacy") {
      const res = await invokeCmd("stop_legacy_singbox");
      showFeedback(
        el.actionFeedback,
        `已停止旧版遗留代理进程 (${res.stopped_pids.length} 个)`
      );
    } else if (action === "restart_claude") {
      await invokeCmd("restart_claude_desktop");
      showFeedback(el.actionFeedback, "已重启 Claude 桌面端，连接已切换至新加坡固定出口");
    }
    await refreshSnapshot();
  } catch (err) {
    showFeedback(el.actionFeedback, String(err), true);
  }
}

function renderProxyGroups(snapshot) {
  const safeGroups = sanitizeProxyGroupsForDisplay(snapshot.proxy_groups);
  el.proxyGroups.innerHTML = "";
  if (safeGroups.length === 0) {
    el.proxySelectorBox.hidden = true;
    return;
  }

  el.proxySelectorBox.hidden = false;
  for (const grp of safeGroups) {
    const row = document.createElement("div");
    row.className = "proxy-group-row";

    const label = document.createElement("span");
    label.className = "proxy-group-label";
    label.textContent = grp.name;
    label.title = grp.name;
    row.appendChild(label);

    const select = document.createElement("select");
    select.className = "proxy-select";
    for (const candidate of grp.all) {
      const opt = document.createElement("option");
      opt.value = candidate;
      opt.textContent = candidate;
      opt.selected = candidate === grp.now;
      select.appendChild(opt);
    }
    select.addEventListener("change", async () => {
      const chosen = select.value;
      try {
        await invokeCmd("select_proxy", { group: grp.name, proxy: chosen });
        showFeedback(el.subFeedback, `已切换「${grp.name}」节点至：${chosen}`);
      } catch (err) {
        showFeedback(el.subFeedback, String(err), true);
        await refreshSnapshot();
      }
    });
    row.appendChild(select);

    el.proxyGroups.appendChild(row);
  }
}

function renderSnapshot(snapshot) {
  if (!snapshot) {
    return;
  }
  if (!shouldAcceptSnapshot(snapshot.snapshot_seq, lastSnapshotSeq)) {
    return;
  }
  if (typeof snapshot.snapshot_seq === "number" && Number.isFinite(snapshot.snapshot_seq)) {
    lastSnapshotSeq = snapshot.snapshot_seq;
  }
  currentSnapshot = snapshot;

  const view = describeTrafficLightView(snapshot);

  el.trafficLight.className = `traffic-light light-${view.light}`;
  el.headline.textContent = view.headline;
  el.subline.textContent = view.subline;

  el.primaryBtn.textContent = primaryBusy ? "处理中..." : view.primaryLabel;
  el.primaryBtn.disabled = primaryBusy || view.primaryDisabled;
  el.primaryBtn.classList.toggle(
    "stop-mode",
    view.primaryAction === "stop" || view.primaryAction === "force_stop"
  );

  renderFlags(snapshot);
  renderAlerts(snapshot);

  const st = snapshot.status;
  if (st && st.active_member) {
    el.memberMeta.textContent = `成员：${st.active_member} · ${formatDnsProfileLabel(st.dns_profile)}`;
  } else {
    el.memberMeta.textContent = "尚未导入团队凭证";
  }

  const tunnelActive = Boolean(
    st &&
      (st.process_alive ||
        st.tun_up ||
        st.killswitch_active ||
        st.stop_unconfirmed ||
        st.state !== "STOPPED")
  );
  el.teamkeyInput.disabled = tunnelActive || !snapshot.ipc_connected;
  el.teamkeyLabel.title = tunnelActive
    ? "请先停止专线后再导入新的 .teamkey"
    : "选择本地 .teamkey 团队凭证";

  if (snapshot.has_personal_yaml) {
    el.subBadge.textContent = `已缓存 (${Math.max(1, Math.round(snapshot.personal_yaml_bytes / 1024))} KiB)`;
    el.subBadge.classList.add("active");
  } else {
    el.subBadge.textContent = "未配置（海外留空）";
    el.subBadge.classList.remove("active");
  }

  renderProxyGroups(snapshot);

  const allowLaunch = Boolean(snapshot.ready_for_launch);
  el.launchChromeBtn.disabled = !allowLaunch;
  el.launchClaudeBtn.disabled = !allowLaunch;
  el.claudeInstallHint.textContent = snapshot.claude_install_path
    ? "零代理直启 · 已检测到本地安装"
    : "未检测到本地安装";
}

async function refreshSnapshot(observeOnly = false) {
  try {
    const snap = await invokeCmd("get_snapshot", { observeOnly: observeOnly === true });
    renderSnapshot(snap);
  } catch (err) {
    if (!observeOnly) showFeedback(el.actionFeedback, String(err), true);
  }
}

el.primaryBtn.addEventListener("click", async () => {
  if (!currentSnapshot || primaryBusy) {
    return;
  }
  const view = describeTrafficLightView(currentSnapshot);
  let observeOnly = view.primaryAction === "start";
  primaryBusy = true;
  renderSnapshot(currentSnapshot);
  showFeedback(el.actionFeedback, "");

  try {
    if (view.primaryAction === "start") {
      const res = await invokeCmd("start_tunnel");
      observeOnly = res?.ok !== true;
      if (res.warnings && res.warnings.length > 0) {
        showFeedback(el.actionFeedback, `专线启动提示：${res.warnings.join("；")}`, !res.ok);
      } else if (res.ok) {
        showFeedback(el.actionFeedback, "新加坡固定出口专线已就绪");
      }
    } else if (view.primaryAction === "stop") {
      await invokeCmd("stop_tunnel", { force: false });
      showFeedback(el.actionFeedback, "已停止新加坡固定出口专线");
    } else if (view.primaryAction === "force_stop") {
      await invokeCmd("stop_tunnel", { force: true });
      showFeedback(el.actionFeedback, "已强制停止并确认内核退出");
    }
  } catch (err) {
    observeOnly = view.primaryAction === "start";
    showFeedback(el.actionFeedback, typeof err?.mode_refusal === "string" ? err.mode_refusal : String(err), true);
  } finally {
    primaryBusy = false;
    await refreshSnapshot(observeOnly);
  }
});

el.teamkeyInput.addEventListener("change", async (evt) => {
  const file = evt.target.files && evt.target.files[0];
  evt.target.value = "";
  if (!file) {
    return;
  }
  const metaCheck = validateTeamKeyFileMeta(file.name, file.size);
  if (!metaCheck.ok) {
    showFeedback(el.teamkeyFeedback, metaCheck.error, true);
    return;
  }
  try {
    const buf = await file.arrayBuffer();
    const b64 = bytesToBase64(buf);
    const res = await invokeCmd("import_teamkey", { rawBytesB64: b64 });
    showFeedback(
      el.teamkeyFeedback,
      `已导入成员「${res.member_name}」凭证（出口 ${res.expected_exit_ip}）`
    );
    await refreshSnapshot();
  } catch (err) {
    showFeedback(el.teamkeyFeedback, String(err), true);
  }
});

el.syncSubBtn.addEventListener("click", async () => {
  if (syncBusy) {
    return;
  }
  const urlCheck = validateSubscriptionUrl(el.subUrlInput.value || "");
  if (!urlCheck.ok) {
    showFeedback(el.subFeedback, urlCheck.error, true);
    return;
  }
  syncBusy = true;
  el.syncSubBtn.disabled = true;
  el.syncSubBtn.textContent = "同步中...";
  showFeedback(el.subFeedback, "");
  try {
    const res = await invokeCmd("sync_subscription_url", {
      subscriptionUrl: urlCheck.url,
    });
    // Clear raw URL containing query tokens immediately from UI state on success.
    el.subUrlInput.value = "";
    const applyRes = res.apply_result || {};
    const warnText =
      applyRes.warnings && applyRes.warnings.length > 0
        ? `；提示：${applyRes.warnings.join("；")}`
        : "";
    showFeedback(
      el.subFeedback,
      `订阅同步成功并已缓存（来源：${res.source_label}，清洗 ${applyRes.stripped_claude_rules_count ?? 0} 条 Claude 规则${warnText}）`
    );
    try {
      const savedYaml = await invokeCmd("load_personal_subscription_text");
      if (savedYaml) {
        el.yamlInput.value = savedYaml;
      }
    } catch {
      // Optional refresh of advanced textarea.
    }
    await refreshSnapshot();
  } catch (err) {
    showFeedback(el.subFeedback, String(err), true);
  } finally {
    syncBusy = false;
    el.syncSubBtn.disabled = false;
    el.syncSubBtn.textContent = "同步订阅";
  }
});

el.yamlFileInput.addEventListener("change", async (evt) => {
  const file = evt.target.files && evt.target.files[0];
  evt.target.value = "";
  if (!file) {
    return;
  }
  if (file.size > 8 * 1024 * 1024) {
    showFeedback(el.subFeedback, "所选 YAML 文件超过 8 MiB 最大限制", true);
    return;
  }
  const text = await file.text();
  el.yamlInput.value = text;
  showFeedback(el.subFeedback, "已加载本地 YAML 内容，请点击「保存并应用」");
});

el.applySubBtn.addEventListener("click", async () => {
  const text = el.yamlInput.value || "";
  const check = validatePersonalYamlLength(text);
  if (!check.ok) {
    showFeedback(el.subFeedback, check.error, true);
    return;
  }
  try {
    const res = await invokeCmd("save_and_apply_subscription", { yamlContent: text });
    const warnText =
      res.warnings && res.warnings.length > 0 ? `；提示：${res.warnings.join("；")}` : "";
    showFeedback(
      el.subFeedback,
      `已保存并同步配置（自动清洗 ${res.stripped_claude_rules_count} 条 Claude 相关规则${warnText}）`
    );
    await refreshSnapshot();
  } catch (err) {
    showFeedback(el.subFeedback, String(err), true);
  }
});

el.clearSubBtn.addEventListener("click", async () => {
  try {
    el.yamlInput.value = "";
    el.subUrlInput.value = "";
    await invokeCmd("clear_subscription");
    showFeedback(el.subFeedback, "已清空个人配置（非 Claude 网站将使用直连）");
    await refreshSnapshot();
  } catch (err) {
    showFeedback(el.subFeedback, String(err), true);
  }
});

el.launchChromeBtn.addEventListener("click", async () => {
  showFeedback(el.actionFeedback, "");
  try {
    await invokeCmd("launch_isolated_chrome");
    showFeedback(el.actionFeedback, "已启动零代理隔离浏览器访问 claude.ai");
    await refreshSnapshot();
  } catch (err) {
    showFeedback(el.actionFeedback, String(err), true);
  }
});

el.launchClaudeBtn.addEventListener("click", async () => {
  showFeedback(el.actionFeedback, "");
  try {
    await invokeCmd("launch_claude_desktop");
    showFeedback(el.actionFeedback, "已启动 Claude 桌面端（零代理模式）");
    await refreshSnapshot();
  } catch (err) {
    showFeedback(el.actionFeedback, String(err), true);
  }
});

el.disableProxyBtn.addEventListener("click", async () => {
  showFeedback(el.teamkeyFeedback, "");
  try {
    const msg = await invokeCmd("disable_system_proxy");
    showFeedback(el.teamkeyFeedback, msg);
    await refreshSnapshot();
  } catch (err) {
    showFeedback(el.teamkeyFeedback, String(err), true);
  }
});

el.copyDiagBtn.addEventListener("click", async () => {
  showFeedback(el.teamkeyFeedback, "");
  try {
    const report = await invokeCmd("collect_diagnostics");
    let copied = false;
    if (navigator.clipboard && navigator.clipboard.writeText) {
      try {
        await navigator.clipboard.writeText(report.full_text);
        copied = true;
      } catch {
        copied = false;
      }
    }
    if (!copied) {
      await invokeCmd("copy_to_clipboard", { text: report.full_text });
    }
    showFeedback(el.teamkeyFeedback, "已复制脱敏诊断报告到剪贴板（不含任何敏感凭证）");
  } catch (err) {
    showFeedback(el.teamkeyFeedback, `诊断复制失败：${err}`, true);
  }
});

function showExitModal(prompt) {
  currentExitPrompt = prompt;
  el.exitModalMsg.textContent = prompt.message;
  el.exitModalList.innerHTML = "";
  showFeedback(el.exitModalError, "");

  const bullets = [];
  if (prompt.status_unknown) {
    bullets.push("未确认后台守护服务实时状态：可先点击主界面「一键诊断并复制报告」核查服务是否运行或权限是否异常，再点击重试安全退出");
  } else if (prompt.tunnel_active) {
    bullets.push("将停止新加坡固定出口专线并确认虚拟网卡释放");
  }
  if (prompt.claude_desktop_pids && prompt.claude_desktop_pids.length > 0) {
    bullets.push(`将先关闭 Claude 桌面端进程 (${prompt.claude_desktop_pids.length} 个) 并确认退出`);
  }
  if (prompt.isolated_chrome_pids && prompt.isolated_chrome_pids.length > 0) {
    bullets.push(`将先关闭工作隔离浏览器 (${prompt.isolated_chrome_pids.length} 个，不关闭日常个人浏览器) 并确认退出`);
  }
  if (prompt.blocked_by_cli && prompt.claude_cli_pids && prompt.claude_cli_pids.length > 0) {
    bullets.push(`检测到 ${prompt.claude_cli_pids.length} 个终端 claude CLI 正在运行：请先关闭 CLI 再点退出`);
  }
  if (Array.isArray(prompt.process_scan_errors)) {
    for (const scanErr of prompt.process_scan_errors) {
      bullets.push(scanErr);
    }
  }

  for (const text of bullets) {
    const li = document.createElement("li");
    li.textContent = text;
    el.exitModalList.appendChild(li);
  }

  const hasErrors = Array.isArray(prompt.process_scan_errors) && prompt.process_scan_errors.length > 0;
  el.exitConfirmBtn.textContent = prompt.blocked_by_cli
    ? "我已关闭 CLI，重试安全退出"
    : prompt.status_unknown || hasErrors
    ? "重新检查并安全退出"
    : prompt.tunnel_active
    ? "关闭关联应用并停止专线"
    : "关闭关联应用并退出";
  el.exitModal.hidden = false;
}

el.exitCancelBtn.addEventListener("click", () => {
  currentExitPrompt = null;
  el.exitModal.hidden = true;
});

el.exitConfirmBtn.addEventListener("click", async () => {
  if (!currentExitPrompt) {
    return;
  }
  el.exitConfirmBtn.disabled = true;
  showFeedback(el.exitModalError, "");
  try {
    await invokeCmd("confirm_exit", {
      stopTunnel: Boolean(currentExitPrompt.tunnel_active || currentExitPrompt.status_unknown),
      closeApps: true,
      forceStop: Boolean(currentExitPrompt.stop_unconfirmed),
    });
  } catch (err) {
    showFeedback(el.exitModalError, String(err), true);
  } finally {
    el.exitConfirmBtn.disabled = false;
  }
});

function startEntryMonitor(only) {
  const panel = document.getElementById("entry-panel");
  const list = document.getElementById("entry-current");
  const timing = document.getElementById("entry-timing");
  const labels = {cli:"Claude Code",chrome:"隔离 Chrome",desktop:"Claude Desktop（仅观测）"};
  let rows = [];
  let received = -Infinity;
  let revision = 0;
  let lastLogged = "";
  let loggedAt = 0;
  const lastByEntry = new Map();
  function paint() {
    const now = Date.now();
    const fresh = performance.now() - received <= 1900;
    const current = fresh ? [...rows] : [];
    for (const entry of Object.keys(labels)) {
      if (!current.some(r => r.entry === entry)) current.push({...lastByEntry.get(entry),entry, valid:false, pac:"unobserved", outcome:"pending"});
    }
    const children = current.map(r => {
      const row = document.createElement("p");
      const view = describeEntry(r,now);
      const title=document.createElement("strong");
      title.textContent=labels[r.entry] + " · " + view.state;
      row.append(title,document.createElement("br"),view.detail);
      if (Number.isFinite(r.last_success_ms)) {
        row.append(document.createElement("br"),"最近核验 " + Math.max(0,Math.floor((now-r.last_success_ms)/1000)) + " 秒前（" + new Date(r.last_success_ms).toLocaleTimeString() + "）");
      }
      if (r.generation) row.append(document.createElement("br"),"代次 " + r.generation
        + " · 到期 " + (Number.isFinite(r.expires_ms) ? new Date(r.expires_ms).toLocaleTimeString() : "尚无证明"));
      row.dataset.state=view.state;
      row.dataset.entry=r.entry;
      row.dataset.generation=r.generation || "";
      return row;
    });
    list.replaceChildren(...children);
    if (only) {
      const samples=children.map(el=>({entry:el.dataset.entry,generation:el.dataset.generation||null,
        verdict:el.dataset.state==="已验证"?"verified":el.dataset.state==="已观察到旁路"?"bypass":"unverified"}));
      const key=JSON.stringify(samples);
      if (key!==lastLogged || now-loggedAt>=1000) {
        lastLogged=key; loggedAt=now;
        invokeCmd("record_entry_render",{utcMs:now,rows:samples}).catch(()=>{});
      }
    }
  }
  async function poll() {
    const version=++revision;
    let deadline;
    try {
      const snap=await Promise.race([invokeCmd("get_entry_status"),
        new Promise((_,reject)=>{deadline=setTimeout(()=>reject(new Error("观测超时")),900);})]);
      if (version!==revision) return;
      rows=[...snap.sessions.filter(r=>r.entry==="chrome" || r.entry==="cli"),{entry:"desktop",...snap.desktop}];
      for(const r of rows) if(Number.isFinite(r.last_success_ms)) lastByEntry.set(r.entry,{last_success_ms:r.last_success_ms});
      received=performance.now();
      timing.textContent="界面检测周期 Δ " + snap.delta_ms/1000 + " 秒 · 出口探针 " + snap.probe_ms/1000 + " 秒 · 证明有效期 " + snap.ttl_ms/1000 + " 秒";
    } catch {
      if (version!==revision) return;
      rows=[]; received=-Infinity;
    } finally {clearTimeout(deadline);}
    paint();
    panel.hidden=false;

  }
  // Expire stale data even if the native bridge stops replying.
  setInterval(paint,250);
  setInterval(poll,1000);
  poll();
}

async function bootstrap() {
  if (navigator.platform.startsWith("Mac")) {
    const only = await invokeCmd("entry_panel_only").catch(()=>false);
    if (only) {
      for (const card of document.querySelectorAll(".app-shell > :not(#entry-panel)")) card.hidden=true;
      document.title="Guard · 入口核验";
    }
    startEntryMonitor(only);
    if (only) return;
  }
  try {
    const savedYaml = await invokeCmd("load_personal_subscription_text");
    if (savedYaml) {
      el.yamlInput.value = savedYaml;
    }
  } catch {
    // Best-effort initial preload.
  }

  const evt = getTauriEvent();
  if (evt) {
    await evt.listen("claude-guard://snapshot", (event) => {
      if (event && event.payload) {
        renderSnapshot(event.payload);
      }
    });
    await evt.listen("claude-guard://exit-prompt", (event) => {
      if (event && event.payload) {
        showExitModal(event.payload);
      }
    });
  }

  await refreshSnapshot();
}

bootstrap();
