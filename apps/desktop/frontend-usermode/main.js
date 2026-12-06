const { invoke } = window.__TAURI__.core;
const el = (id) => document.getElementById(id);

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
    const state = await invoke("usermode_snapshot");
    el("chrome").textContent = state.chrome;
    el("cli").textContent = state.cli;
    el("detail").textContent = state.detail || "";
    el("managed").disabled = !state.can_start;
    el("stop").disabled = !state.can_stop;
    el("reset").disabled = !state.can_reset;
    el("recover").disabled = !state.can_recover;
    if (state.confirm_first && !el("first").open) el("first").showModal();
    if (!state.confirm_first && el("first").open) el("first").close();
  } catch {
    el("chrome").textContent = "未验证";
    el("cli").textContent = "未验证";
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
