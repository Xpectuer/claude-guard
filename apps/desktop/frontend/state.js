/**
 * Pure UI formatting and validation helpers for Claude Guard desktop (zero external deps).
 */

export const MAX_TEAMKEY_FILE_BYTES = 48 * 1024;
export const MAX_PERSONAL_YAML_BYTES = 8 * 1024 * 1024;

/**
 * Convert an ArrayBuffer / Uint8Array into a standard Base64 string without stack overflow.
 */
export function bytesToBase64(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < arr.length; i += chunkSize) {
    const slice = arr.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...slice);
  }
  return btoa(binary);
}

/**
 * Validate a selected `.teamkey` file metadata before reading/encoding.
 */
export function validateTeamKeyFileMeta(name, sizeBytes) {
  if (!name || typeof name !== "string") {
    return { ok: false, error: "请选择有效的 .teamkey 团队凭证文件" };
  }
  if (!Number.isFinite(sizeBytes) || sizeBytes <= 0) {
    return { ok: false, error: "所选团队凭证文件为空" };
  }
  if (sizeBytes > MAX_TEAMKEY_FILE_BYTES) {
    return {
      ok: false,
      error: "所选团队凭证文件超过 48 KiB 安全限制",
    };
  }
  return { ok: true };
}

/**
 * Validate personal YAML text length in UTF-8 bytes before saving/applying.
 */
export function validatePersonalYamlLength(text) {
  if (typeof text !== "string") {
    return { ok: false, error: "订阅内容必须为文本格式" };
  }
  const byteLen = new TextEncoder().encode(text).length;
  if (byteLen > MAX_PERSONAL_YAML_BYTES) {
    return {
      ok: false,
      error: "个人订阅内容超过 8 MiB 最大限制",
    };
  }
  return { ok: true, byteLen };
}

/**
 * Validate a personal subscription URL strictly for http:// or https:// without credentials.
 */
export function validateSubscriptionUrl(rawUrl) {
  if (typeof rawUrl !== "string" || !rawUrl.trim()) {
    return { ok: false, error: "请输入个人机场订阅 URL" };
  }
  let parsed;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    return { ok: false, error: "订阅 URL 格式无效（仅支持 http:// 或 https://）" };
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return { ok: false, error: "订阅 URL 仅支持 http:// 或 https:// 协议" };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, error: "订阅 URL 不允许包含内嵌用户名或密码" };
  }
  if (!parsed.hostname) {
    return { ok: false, error: "订阅 URL 缺少有效主机名" };
  }
  return { ok: true, url: parsed.toString() };
}

/**
 * Enforce monotonic UI snapshot rendering so stale out-of-order snapshots cannot revert UI state.
 */
export function shouldAcceptSnapshot(nextSeq, lastSeq) {
  if (typeof nextSeq !== "number" || !Number.isFinite(nextSeq)) {
    return true;
  }
  if (typeof lastSeq !== "number" || !Number.isFinite(lastSeq)) {
    return true;
  }
  return nextSeq >= lastSeq;
}

/**
 * Derive block 1 display headline, subtitle, and primary switch metadata from `UiSnapshot`.
 */
export function describeTrafficLightView(snapshot) {
  if (!snapshot) {
    return {
      light: "gray",
      headline: "正在连接后台服务 · 新加坡固定出口",
      subline: "正在读取专线状态...",
      canStart: false,
      canStop: false,
      primaryAction: "wait",
      primaryLabel: "正在初始化...",
      primaryDisabled: true,
    };
  }

  const st = snapshot.status;
  const light = snapshot.traffic_light || "gray";
  const hasTeamKey = Boolean(st && st.active_member);
  const exitIp = st && st.expected_exit_ip ? st.expected_exit_ip : "";

  if (!snapshot.ipc_connected) {
    return {
      light,
      headline: snapshot.ipc_identity_error
        ? "守护服务身份校验异常 · 已阻断"
        : "守护服务未连接 · 新加坡固定出口",
      subline: snapshot.ipc_identity_error
        ? "本地服务身份未通过校验，拒绝交互"
        : "请先启动或安装后台守护服务",
      canStart: false,
      canStop: false,
      primaryAction: "none",
      primaryLabel: "服务未就绪",
      primaryDisabled: true,
    };
  }

  if (light === "green") {
    return {
      light: "green",
      headline: "专线已就绪 · 新加坡固定出口",
      subline: exitIp
        ? `当前出口 IP: ${exitIp}（已确认虚拟网卡与双栈路由）`
        : "已确认虚拟网卡与双栈路由",
      canStart: false,
      canStop: true,
      primaryAction: "stop",
      primaryLabel: "停止专线",
      primaryDisabled: false,
    };
  }

  if (light === "yellow") {
    const stateName = st ? st.state : "";
    const connecting =
      stateName === "PRECHECK" ||
      stateName === "STARTING" ||
      stateName === "VERIFYING";
    if (connecting) {
      return {
        light: "yellow",
        headline: "正在建立专线 · 新加坡固定出口",
        subline:
          stateName === "VERIFYING"
            ? "正在核验出口 IP 与安全规则..."
            : "正在检查环境并启动虚拟网卡...",
        canStart: false,
        canStop: true,
        primaryAction: "stop",
        primaryLabel: "取消并停止",
        primaryDisabled: false,
      };
    }
    if (snapshot.early_launch && snapshot.early_launch.needs_restart) {
      return {
        light: "yellow",
        headline: "新加坡固定出口已就绪 · 建议重启桌面端",
        subline: "检测到专线就绪前已开启 Claude 桌面端，请先重启以切换链路",
        canStart: false,
        canStop: true,
        primaryAction: "stop",
        primaryLabel: "停止专线",
        primaryDisabled: false,
      };
    }
    if (snapshot.env_state === "unknown" || snapshot.env_inspect_error) {
      return {
        light: "yellow",
        headline: "环境检查未确认 · 新加坡固定出口",
        subline: "系统代理或冲突检测结果未知，已禁用启动按钮直至恢复确认",
        canStart: hasTeamKey && (!st || st.state === "STOPPED"),
        canStop: Boolean(st && st.state !== "STOPPED"),
        primaryAction: st && st.state !== "STOPPED" ? "stop" : "start",
        primaryLabel: st && st.state !== "STOPPED" ? "停止专线" : (hasTeamKey ? "开启专线" : "请先导入凭证"),
        primaryDisabled: !hasTeamKey && (!st || st.state === "STOPPED"),
      };
    }
    return {
      light: "yellow",
      headline: "环境需清理 · 新加坡固定出口未启动",
      subline: "检测到系统代理已开启，请先关闭后再启动专线",
      canStart: hasTeamKey,
      canStop: false,
      primaryAction: "start",
      primaryLabel: hasTeamKey ? "开启专线" : "请先导入凭证",
      primaryDisabled: !hasTeamKey,
    };
  }

  if (light === "red") {
    let headline = "异常告警 · 新加坡固定出口";
    let subline = "检测到安全告警，请按下方提示处理";
    if (snapshot.orphan_unconfirmed) {
      subline = "orphan_unconfirmed=true：遗留进程未确认退出，需强制停止确认";
    } else if (st && st.stop_unconfirmed) {
      subline = "stop_unconfirmed=true：后台核心停止未确认，请点击强制停止确认";
    } else if (st && st.killswitch_active) {
      const blocking = st.killswitch_network_blocking === true;
      headline = blocking ? "安全阻断生效中" : "安全告警已锁定";
      subline = blocking
        ? "受管虚拟网卡正在拦截 Claude 流量。请排查后点击「停止并重置专线」。"
        : "网络阻断未确认，不可依赖；本应用已禁止启动 Claude。请先停止并重置专线后排查。";
    } else if (st && st.tun_up && !st.tun_interface_confirmed) {
      subline = "tun_interface_confirmed=false：未确认虚拟网卡接管";
    }
    return {
      light: "red",
      headline,
      subline,
      canStart: false,
      canStop: true,
      primaryAction: st && st.stop_unconfirmed ? "force_stop" : "stop",
      primaryLabel: st && st.stop_unconfirmed ? "强制停止确认" : "停止并重置专线",
      primaryDisabled: false,
    };
  }

  return {
    light: "gray",
    headline: "未连接 · 新加坡固定出口",
    subline: hasTeamKey
      ? "团队凭证已就绪，点击开启新加坡固定出口专线"
      : "请先在下方导入团队 .teamkey 凭证文件",
    canStart: hasTeamKey,
    canStop: false,
    primaryAction: "start",
    primaryLabel: hasTeamKey ? "开启专线" : "请先导入凭证",
    primaryDisabled: !hasTeamKey,
  };
}

/**
 * Format DNS profile label cleanly for end users.
 */
export function formatDnsProfileLabel(profile) {
  if (profile === "cn") {
    return "国内分流兼容模式";
  }
  if (profile === "global") {
    return "海外直连模式";
  }
  return "未配置";
}

/**
 * Sanitize proxy group list in the frontend as an extra safety layer.
 */
export function sanitizeProxyGroupsForDisplay(groups) {
  if (!Array.isArray(groups)) {
    return [];
  }
  const blocked = new Set(["GLOBAL", "DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE", "DEFAULT"]);
  return groups
    .filter((g) => {
      if (!g || typeof g.name !== "string") {
        return false;
      }
      const upper = g.name.trim().toUpperCase();
      return upper !== "" && !blocked.has(upper) && !upper.includes("CLAUDE-EXIT");
    })
    .map((g) => ({
      name: g.name,
      type: g.type || "Selector",
      now: g.now || "",
      all: Array.isArray(g.all)
        ? g.all.filter((item) => {
            if (typeof item !== "string") {
              return false;
            }
            const upper = item.trim().toUpperCase();
            return upper !== "" && !upper.includes("CLAUDE-EXIT");
          })
        : [],
    }))
    .filter((g) => g.all.length > 0);
}

/** Evidence for this entry only. A healthy relay has no authority over Desktop. */
export function describeEntry(entry, nowMs) {
  const unknown = "当前不受保护（路径无法验证）";
  if (entry.entry === "desktop") {
    const cause = {failed: "PAC 获取失败，路径证明已撤销", inactive: "系统 PAC 未启用",
      reachable: "PAC 可达，Desktop 请求路径仍无法验证", unobserved: "缺少本轮可归因的路径证据"};
    return { state: entry.bypass === true ? "已观察到旁路" : unknown,
      detail: entry.bypass === true ? "本轮已观察到连接绕过指定回环代理，仅证连接，未验证请求" : cause[entry.pac] || cause.unobserved };
  }
  const verified = entry.valid === true && Number.isFinite(entry.last_success_ms) && Number.isFinite(entry.expires_ms)
    && entry.last_success_ms <= nowMs && entry.expires_ms > nowMs;
  const details = {wrong_exit:"实际出口与预期不符",unavailable:"监听、中继或代理核验失败",no_result:"本轮探针没有结果",pending:"等待本轮证据"};
  return { state: verified ? "已验证" : unknown,
    detail: [verified ? (entry.entry === "chrome" ? "启动连接和出口已核验，未验证具体请求" : "启动门槛及出口已核验，未验证具体请求") : "",
      details[entry.outcome] || "", entry.outcome === "matched" && !verified ? "当前证明无效或已到期" : ""].filter(Boolean).join("。") };
}
