const { invoke } = window.__TAURI__.core;
const el = (id) => document.getElementById(id);

function proofRow(id) {
  const row = el(id);
  const text = row.querySelector(".label");
  function show(light, label) {
    row.dataset.light = light;
    if (text.textContent !== label) text.textContent = label;
  }
  const proofs = new Map();
  let revoke = () => {};
  let timer;
  const check = () => revoke();
  document.addEventListener("visibilitychange", check);
  window.addEventListener("pageshow", check);
  return ({light, label}, utcDeadline, observedAt, requestedAt, proofId, maxLifetime) => {
    // Past one full lifetime, no new request can observe that same live proof.
    for (const [key, proof] of proofs) {
      if (requestedAt > proof.forgetAfter) proofs.delete(key);
    }
    window.clearTimeout(timer);
    if (light !== "green") {
      revoke = () => {};
      show(light, label);
      return;
    }
    // Start the local countdown at dispatch. Waiting for an IPC reply cannot
    // give its proof additional time, even if the wall clock moved backwards.
    if (!proofId || !Number.isFinite(maxLifetime) || maxLifetime <= 0) {
      show("red", "未验证");
      revoke = () => {};
      return;
    }
    const prior = proofs.get(proofId);
    const remainingAtSample = Math.min(utcDeadline - observedAt, maxLifetime);
    const deadline = Math.min(prior?.deadline ?? Infinity, requestedAt + remainingAtSample);
    proofs.set(proofId, { deadline, forgetAfter: performance.now() + maxLifetime });
    revoke = () => {
      window.clearTimeout(timer);
      const remaining = Math.min(utcDeadline - Date.now(), deadline - performance.now());
      if (Number.isFinite(utcDeadline) && Number.isFinite(observedAt) && remaining > 0) {
        show("green", label);
        timer = window.setTimeout(check, remaining);
      } else {
        proofs.get(proofId).deadline = -Infinity;
        show("red", "未验证");
        revoke = () => {};
      }
    };
    check();
  };
}
const showChrome = proofRow("chrome");
const showCli = proofRow("cli");

async function action(command) {
  try {
    el("notice").textContent = "";
    await invoke(command);
  } catch (error) {
    el("notice").textContent = String(error);
  }
}

async function refresh() {
  try {
    const requestedAt = performance.now();
    const state = await invoke("usermode_snapshot");
    showChrome(state.chrome, state.chrome_expires_at_ms, state.observed_at_ms, requestedAt, state.chrome_proof_id, state.max_proof_lifetime_ms);
    showCli(state.cli, state.cli_expires_at_ms, state.observed_at_ms, requestedAt, state.cli_proof_id, state.max_proof_lifetime_ms);
    el("detail").textContent = state.detail || "";
    el("managed").disabled = !state.can_start;
    el("stop").disabled = !state.can_stop;
    el("reset").disabled = !state.can_reset;
    el("recover").disabled = !state.can_recover;
    if (state.confirm_first && !el("first").open) el("first").showModal();
    if (!state.confirm_first && el("first").open) el("first").close();
  } catch {
    const failed = {light: "red", label: "状态读取失败，未验证"};
    showChrome(failed);
    showCli(failed);
  } finally {
    window.setTimeout(refresh, 1000);
  }
}

el("managed").onclick = () => action("usermode_prepare_chrome");
el("daily").onclick = () => action("usermode_daily_chrome");
el("stop").onclick = () => action("usermode_stop_chrome");
el("recover").onclick = () => action("usermode_recover_chrome");
el("import").onclick = () => el("credential-file").click();
el("credential-file").onchange = async () => {
  const picker = el("credential-file");
  const file = picker.files[0];
  picker.value = "";
  if (!file) return;
  try {
    if (!file.size || file.size > 48 * 1024) throw new Error("请选择有效的签名凭据文件");
    const bytes = new Uint8Array(await file.arrayBuffer());
    try {
      await invoke("usermode_import_credential", { bytes: Array.from(bytes) });
      el("notice").textContent = "凭据已导入";
    } finally {
      bytes.fill(0);
    }
  } catch (error) {
    el("notice").textContent = String(error);
  }
};
el("confirm-first").onclick = () => action("usermode_confirm_chrome");
el("cancel-first").onclick = () => action("usermode_cancel_chrome");
el("first").oncancel = () => action("usermode_cancel_chrome");
el("reset").onclick = () => el("reset-confirm").showModal();
el("confirm-reset").onclick = () => {
  el("reset-confirm").close();
  action("usermode_reset_profile");
};
el("cancel-reset").onclick = () => el("reset-confirm").close();
refresh();
