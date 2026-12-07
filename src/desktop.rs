//! Linux desktop window. Only bundled assets can reach the vault bridge.

mod vault;

use std::borrow::Cow;
use std::path::Path;
use std::rc::{Rc, Weak};

use anyhow::{Context, Result};
use gtk::prelude::*;
use wry::http::{Request, Response, StatusCode};
use wry::{NewWindowResponse, WebView, WebViewBuilder, WebViewBuilderExtUnix};
use zeroize::Zeroizing;

const PAGE: &str = "jinnang://app/";
const ICON: &[u8] = include_bytes!("../docs/assets/brand/jinnang-icon-256.png");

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

pub fn open(dir: &Path) -> Result<()> {
    gtk::init().context("cannot open a Linux desktop session")?;
    let window = gtk::Window::new(gtk::WindowType::Toplevel);
    window.set_title("Jinnang 锦囊");
    window.set_default_size(1180, 800);
    window.set_size_request(690, 520);
    let icon = gtk::gdk_pixbuf::Pixbuf::from_read(std::io::Cursor::new(ICON))?;
    window.set_icon(Some(&icon));
    let container = gtk::Box::new(gtk::Orientation::Vertical, 0);
    window.add(&container);
    window.connect_destroy(|_| gtk::main_quit());

    let view_slot = Rc::new(std::cell::OnceCell::<Weak<WebView>>::new());
    let reply_view = Rc::clone(&view_slot);
    let dir = dir.to_path_buf();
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
                let id = message.id;
                let dir = dir.clone();
                let view = reply_view.get().cloned().unwrap_or_default();
                gtk::glib::MainContext::default().spawn_local(async move {
                    let reply = match message.action {
                        vault::Action::Copy { reference } => copy_reference(&reference),
                        action => gtk::gio::spawn_blocking(move || {
                            vault::dispatch(&dir, action, message.passphrase)
                        })
                        .await
                        .unwrap_or_else(|_| vault::error("操作未完成，请刷新凭证库后重试。")),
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
    if let Ok(entry) = jinnang::refs::Reference::parse_entry(reference) {
        let clipboard = gtk::Clipboard::get(&gtk::gdk::SELECTION_CLIPBOARD);
        clipboard.set_text(&entry.to_string());
        clipboard.store();
        return vault::ok(serde_json::Value::Null);
    }
    vault::error("无法复制此引用。")
}
