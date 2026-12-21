//! Linux desktop window. Only bundled assets can reach the vault bridge.

use std::borrow::Cow;
use std::path::Path;
use std::rc::{Rc, Weak};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use gtk::prelude::*;
use serde_json::{Value, json};
use wry::http::{Request, Response, StatusCode};
use wry::{NewWindowResponse, WebView, WebViewBuilder, WebViewBuilderExtUnix};
use zeroize::Zeroizing;

use crate::desktop_entry::ICON_256 as ICON;
use crate::desktop_vault as vault;

const PAGE: &str = "jinnang://app/";

fn asset(request: Request<Vec<u8>>) -> Response<Cow<'static, [u8]>> {
    let builder = Response::builder()
        .header("X-Content-Type-Options", "nosniff")
        .header("Cache-Control", "no-store")
        .header(
            "Content-Security-Policy",
            "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        );
    if request.method() == wry::http::Method::GET {
        let content: Option<(&str, &[u8])> = match request.uri().to_string().as_str() {
            PAGE => Some((
                "text/html; charset=utf-8",
                include_bytes!("desktop/index.html"),
            )),
            "jinnang://app/app.js" => Some((
                "text/javascript; charset=utf-8",
                include_bytes!("desktop/app.js"),
            )),
            "jinnang://app/style.css" => Some((
                "text/css; charset=utf-8",
                include_bytes!("desktop/style.css"),
            )),
            "jinnang://app/icon.png" => Some(("image/png", ICON)),
            _ => None,
        };
        if let Some((kind, bytes)) = content {
            return builder
                .header("Content-Type", kind)
                .body(Cow::Borrowed(bytes))
                .unwrap();
        }
    }
    builder
        .status(StatusCode::NOT_FOUND)
        .body(Cow::Borrowed(&[] as &[u8]))
        .unwrap()
}

fn lock_session(
    session: &Arc<Mutex<vault::DesktopSession>>,
) -> std::sync::MutexGuard<'_, vault::DesktopSession> {
    session
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

pub fn open(dir: &Path) -> Result<()> {
    gtk::glib::set_prgname(Some("jinnang-gui"));
    gtk::glib::set_application_name("Jinnang 锦囊");
    gtk::init().context("cannot open a Linux desktop session")?;
    let window = gtk::Window::new(gtk::WindowType::Toplevel);
    window.set_title("Jinnang 锦囊");
    // gtk-rs 0.18 has no safe `WindowExt::set_wmclass` wrapper (removed
    // upstream), so call the same underlying C function directly.
    {
        let wmclass_name = std::ffi::CString::new("jinnang-gui").unwrap();
        let wmclass_class = std::ffi::CString::new("Jinnang").unwrap();
        unsafe {
            gtk::ffi::gtk_window_set_wmclass(
                window.as_ptr(),
                wmclass_name.as_ptr(),
                wmclass_class.as_ptr(),
            )
        };
    }
    window.set_default_size(1180, 800);
    window.set_size_request(690, 520);
    let icon = gtk::gdk_pixbuf::Pixbuf::from_read(std::io::Cursor::new(ICON))?;
    window.set_icon(Some(&icon));
    let container = gtk::Box::new(gtk::Orientation::Vertical, 0);
    window.add(&container);

    let session = Arc::new(Mutex::new(vault::DesktopSession::new()));
    let destroy_session = Arc::clone(&session);
    window.connect_destroy(move |_| {
        lock_session(&destroy_session).lock();
        gtk::main_quit();
    });

    let view_slot = Rc::new(std::cell::OnceCell::<Weak<WebView>>::new());
    let reply_view = Rc::clone(&view_slot);
    let dir = dir.to_path_buf();
    let ipc_session = Arc::clone(&session);
    let ipc_window = window.clone();
    let view = Rc::new(
        WebViewBuilder::new()
            .with_incognito(true)
            .with_devtools(false)
            .with_custom_protocol("jinnang".into(), |_id, request| asset(request))
            .with_navigation_handler(|uri| uri == PAGE)
            .with_new_window_req_handler(|_, _| NewWindowResponse::Deny)
            .with_ipc_handler(move |request| {
                let trusted = request.uri() == PAGE;
                let body = Zeroizing::new(request.into_body());
                if !trusted {
                    return;
                }
                let Ok(message) = serde_json::from_str::<vault::Message>(&body) else {
                    return;
                };
                let vault::Message {
                    id,
                    action,
                    passphrase,
                } = message;
                let dir = dir.clone();
                let session = Arc::clone(&ipc_session);
                let window = ipc_window.clone();
                let view = reply_view.get().cloned().unwrap_or_default();
                gtk::glib::MainContext::default().spawn_local(async move {
                    let reply = match action {
                        vault::Action::Copy { reference } => copy_reference(&reference),
                        vault::Action::CopySecret {
                            target,
                            version,
                            field,
                            deleted,
                        } => {
                            let worker_session = Arc::clone(&session);
                            let worker_dir = dir.clone();
                            let read = gtk::gio::spawn_blocking(move || {
                                let guard = lock_session(&worker_session);
                                vault::read_secret_for_copy(
                                    &worker_dir,
                                    &guard,
                                    target,
                                    version,
                                    &field,
                                    deleted,
                                )
                            })
                            .await;
                            match read {
                                Ok(vault::SecretRead::Ready(value)) => {
                                    let clipboard =
                                        gtk::Clipboard::get(&gtk::gdk::SELECTION_CLIPBOARD);
                                    clipboard.set_text(&value);
                                    clipboard.store();
                                    vault::ok(Value::Null)
                                }
                                Ok(vault::SecretRead::AuthRequired) => {
                                    json!({ "status": "auth_required" })
                                }
                                Ok(vault::SecretRead::Error(reply)) => reply,
                                Err(_) => vault::error("操作未完成，请刷新凭证库后重试。"),
                            }
                        }
                        vault::Action::ExportField {
                            target,
                            version,
                            field,
                            deleted,
                        } => {
                            let worker_session = Arc::clone(&session);
                            let worker_dir = dir.clone();
                            let read = gtk::gio::spawn_blocking(move || {
                                let guard = lock_session(&worker_session);
                                vault::read_field_for_export(
                                    &worker_dir,
                                    &guard,
                                    target,
                                    version,
                                    &field,
                                    deleted,
                                )
                            })
                            .await;
                            match read {
                                Ok(vault::ExportRead::Ready {
                                    suggested_name,
                                    bytes,
                                }) => {
                                    let chooser = gtk::FileChooserNative::new(
                                        Some("导出受保护字段"),
                                        Some(&window),
                                        gtk::FileChooserAction::Save,
                                        Some("保存"),
                                        Some("取消"),
                                    );
                                    chooser.set_current_name(&suggested_name);
                                    chooser.set_do_overwrite_confirmation(true);
                                    if chooser.run() == gtk::ResponseType::Accept {
                                        match chooser.file().and_then(|file| file.path()) {
                                            Some(path) => {
                                                let path_text = path.display().to_string();
                                                let written = gtk::gio::spawn_blocking(move || {
                                                    vault::write_exported_file(&path, &bytes)
                                                })
                                                .await;
                                                match written {
                                                    Ok(Ok(())) => vault::ok(json!({
                                                        "saved": true,
                                                        "path": path_text,
                                                    })),
                                                    _ => vault::error(
                                                        "文件未能保存，请选择其他位置后重试。",
                                                    ),
                                                }
                                            }
                                            None => vault::error("未能确定保存位置，请重试。"),
                                        }
                                    } else {
                                        vault::ok(json!({ "saved": false }))
                                    }
                                }
                                Ok(vault::ExportRead::AuthRequired) => {
                                    json!({ "status": "auth_required" })
                                }
                                Ok(vault::ExportRead::Error(reply)) => reply,
                                Err(_) => vault::error("操作未完成，请刷新凭证库后重试。"),
                            }
                        }
                        action => {
                            let worker_dir = dir.clone();
                            gtk::gio::spawn_blocking(move || {
                                let mut guard = lock_session(&session);
                                vault::dispatch(&worker_dir, &mut guard, action, passphrase)
                            })
                            .await
                            .unwrap_or_else(|_| vault::error("操作未完成，请刷新凭证库后重试。"))
                        }
                    };
                    if let Some(view) = view.upgrade() {
                        let response = serde_json::to_string(&reply.to_string()).unwrap();
                        let _ = view.evaluate_script(&format!(
                            "window.jinnangReply({id}, JSON.parse({response}));"
                        ));
                    }
                });
            })
            .with_url(PAGE)
            .build_gtk(&container)?,
    );
    let _ = view_slot.set(Rc::downgrade(&view));
    window.show_all();
    gtk::main();
    Ok(())
}

fn copy_reference(reference: &str) -> serde_json::Value {
    if let Ok(entry) = crate::refs::Reference::parse_entry(reference) {
        let clipboard = gtk::Clipboard::get(&gtk::gdk::SELECTION_CLIPBOARD);
        clipboard.set_text(&entry.to_string());
        clipboard.store();
        return vault::ok(serde_json::Value::Null);
    }
    vault::error("无法复制此引用。")
}
