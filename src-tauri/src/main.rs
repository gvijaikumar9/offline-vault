// No console window behind the app in release builds on Windows.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
#![forbid(unsafe_code)]

mod clipboard;
mod commands;
mod paths;
mod settings;
mod state;
mod updates;

use std::{thread, time::Duration};

use tauri::{Emitter, Manager, RunEvent, Url, WebviewUrl, WebviewWindowBuilder, webview::NewWindowResponse};

use crate::{paths::AppPaths, state::AppState};

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        // Used from Rust only (open_url command); no opener permission is granted to the UI.
        .plugin(tauri_plugin_opener::init())
        .setup(|app| {
            let paths = AppPaths::detect(app.handle());
            let webview_dir = paths.webview_dir.clone();
            let portable = paths.portable;
            app.manage(paths);
            let settings = settings::load(app.handle());
            app.manage(AppState::new(settings));

            // Screen-capture protection is on by default. For testing/support
            // only, `--allow-screenshots` turns it off.
            let allow_screenshots = std::env::args().any(|a| a == "--allow-screenshots");
            let mut title = String::from("Offline Vault");
            if portable {
                title.push_str("  (portable)");
            }
            if allow_screenshots {
                title.push_str("  [screenshots allowed - testing]");
            }
            // Created here (not in tauri.conf.json) so portable mode can keep the
            // WebView profile beside the app instead of in the user profile.
            let mut window = WebviewWindowBuilder::new(app, "main", WebviewUrl::default())
                .title(title)
                .inner_size(1040.0, 700.0)
                .min_inner_size(760.0, 500.0)
                .center()
                .content_protected(!allow_screenshots)
                // The window only ever shows the bundled UI: navigating anywhere
                // else (a remote page that could phish the master password or
                // smuggle data out in a URL) is refused, and so are pop-ups.
                .on_navigation(is_app_page)
                .on_new_window(|_, _| NewWindowResponse::Deny);
            if let Some(dir) = webview_dir {
                window = window.data_directory(dir);
            }
            window.build()?;

            start_auto_lock_watcher(app.handle().clone());
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_start_info,
            commands::get_status,
            commands::pick_vault_file,
            commands::pick_new_vault_file,
            commands::path_exists,
            commands::create_vault,
            commands::unlock_vault,
            commands::lock_vault,
            commands::upgrade_vault,
            commands::list_entries,
            commands::get_entry,
            commands::reveal_password,
            commands::copy_field,
            commands::get_history,
            commands::reveal_history_password,
            commands::copy_history_password,
            commands::create_entry,
            commands::update_entry,
            commands::delete_entry,
            commands::list_trash,
            commands::restore_entry,
            commands::purge_entry,
            commands::empty_trash,
            commands::duplicate_entry,
            commands::get_settings,
            commands::set_settings,
            commands::change_master_password,
            commands::generate_password,
            commands::get_password_health,
            commands::pick_import_file,
            commands::import_preview,
            commands::import_commit,
            commands::import_cancel,
            commands::pick_export_file,
            commands::export_csv,
            commands::toggle_favorite,
            commands::open_url,
            commands::touch,
            commands::get_app_info,
            commands::check_for_updates,
            commands::open_release_page,
        ])
        .build(tauri::generate_context!())
        .expect("error while starting Offline Vault")
        .run(|app, event| {
            // Closing the app must not leave a copied password on the clipboard
            // (the clear timer dies with the process).
            if let RunEvent::Exit = event {
                app.state::<AppState>().lock();
            }
        });
}

/// The bundled UI (`tauri://localhost` on macOS/Linux, `http(s)://tauri.localhost`
/// on Windows), plus the Vite dev server in debug builds.
fn is_app_page(url: &Url) -> bool {
    let bundled = url.scheme() == "tauri" || url.host_str() == Some("tauri.localhost");
    let dev_server = cfg!(debug_assertions) && url.host_str() == Some("127.0.0.1") && url.port() == Some(1420);
    bundled || dev_server
}

/// Locks the vault after the configured idle time and tells the UI.
fn start_auto_lock_watcher(app: tauri::AppHandle) {
    thread::spawn(move || {
        loop {
            thread::sleep(Duration::from_secs(5));
            let state = app.state::<AppState>();
            if state.is_unlocked() && state.auto_lock_after().is_some_and(|d| state.idle_for() >= d) {
                state.lock();
                let _ = app.emit("vault-locked", "idle");
            }
        }
    });
}
