#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    #[cfg(not(feature = "usermode-edition"))]
    claude_guard_ui_lib::run_entry_panel();
    #[cfg(feature = "usermode-edition")]
    std::process::exit(2);
}
