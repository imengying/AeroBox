//! Desktop Wayland backend setup, titlebar drag hook, clipboard bridge, single-instance IPC,
//! and main Slint event-loop bootstrap.

use super::{AppController, AppWindow};
use aerobox_for_linux::{engine::Service, platform};
use anyhow::{Context, Result};
use slint::{CloseRequestResponse, ComponentHandle, LogicalSize, Timer, TimerMode};
use std::{
    cell::Cell,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::{
        fd::AsRawFd,
        unix::{
            fs::OpenOptionsExt,
            net::{UnixListener, UnixStream},
        },
    },
    path::{Path, PathBuf},
    process::ExitCode,
    rc::Rc,
    sync::Arc,
    time::Duration,
};

#[cfg(target_env = "gnu")]
pub(super) fn trim_heap() {
    unsafe {
        libc::malloc_trim(0);
    }
}

#[cfg(not(target_env = "gnu"))]
pub(super) fn trim_heap() {}

pub(super) fn install_titlebar_drag_hook(
    window: &slint::Window,
    header_height: impl Fn() -> f32 + 'static,
    controls_width: impl Fn() -> f32 + 'static,
    can_drag: impl Fn() -> bool + 'static,
    on_double_click: impl Fn() + 'static,
) {
    use i_slint_backend_winit::{
        EventResult, WinitWindowAccessor,
        winit::event::{ElementState, MouseButton, WindowEvent as WinitEvent},
    };
    let cursor_pos = Rc::new(Cell::new((0.0f32, 0.0f32)));
    let last_click = Rc::new(Cell::new(None::<std::time::Instant>));
    window.on_winit_window_event(move |win, event| {
        let scale = win.scale_factor().max(0.5);
        match event {
            WinitEvent::CursorMoved { position, .. } => {
                cursor_pos.set((position.x as f32 / scale, position.y as f32 / scale));
                EventResult::Propagate
            }
            WinitEvent::MouseInput {
                state: ElementState::Pressed,
                button: MouseButton::Left,
                ..
            } => {
                if !can_drag() {
                    return EventResult::Propagate;
                }
                let (x, y) = cursor_pos.get();
                let phys = win.size();
                let logical_w = phys.width as f32 / scale;
                let border = if win.is_maximized() { 0.0 } else { 6.0 };
                let hdr_h = header_height();
                let ctrl_w = controls_width();
                let in_titlebar =
                    y >= border && y < hdr_h && x >= border && x < (logical_w - ctrl_w);
                if !in_titlebar {
                    return EventResult::Propagate;
                }
                let now = std::time::Instant::now();
                let is_double = last_click
                    .get()
                    .is_some_and(|prev| now.duration_since(prev) <= Duration::from_millis(350));
                if is_double {
                    last_click.set(None);
                    on_double_click();
                } else {
                    last_click.set(Some(now));
                    let _ = win.with_winit_window(|ww| {
                        let _ = ww.drag_window();
                    });
                }
                EventResult::PreventDefault
            }
            _ => EventResult::Propagate,
        }
    });
}

pub fn copy_to_clipboard(text: &str) -> Result<()> {
    use slint::platform::Clipboard;
    i_slint_core::context::with_existing_context(|ctx| {
        ctx.platform()
            .set_clipboard_text(text, Clipboard::DefaultClipboard);
    })
    .map_err(|e| anyhow::anyhow!("Wayland 剪贴板未就绪：{e}"))
}

pub fn read_clipboard() -> Result<String> {
    use slint::platform::Clipboard;
    i_slint_core::context::with_existing_context(|ctx| {
        ctx.platform().clipboard_text(Clipboard::DefaultClipboard)
    })
    .map_err(|e| anyhow::anyhow!("Wayland 剪贴板未就绪：{e}"))?
    .filter(|s| !s.is_empty())
    .context("系统剪贴板为空或不可读")
}

pub fn init_desktop_backend(width: i32, height: i32) -> Result<()> {
    use i_slint_backend_winit::winit::{
        dpi::LogicalSize as WinitLogicalSize, platform::wayland::WindowAttributesExtWayland,
    };

    if i_slint_core::context::with_existing_context(|_| ()).is_ok() {
        return Ok(());
    }
    let backend = i_slint_backend_winit::Backend::builder()
        .with_window_attributes_hook(move |attrs| {
            let attrs =
                attrs.with_inner_size(WinitLogicalSize::new(width.max(480), height.max(400)));
            WindowAttributesExtWayland::with_name(attrs, platform::APP_ID, "")
        })
        .build()
        .map_err(|e| anyhow::anyhow!("初始化 Wayland 图形后端失败（仅支持 Wayland）：{e}"))?;
    // Register the winit Backend directly (never wrapped) so SlintContext invokes its internal
    // `bind_context` hook and initializes the winit event loop & XDG portal theme watcher.
    slint::platform::set_platform(Box::new(backend))
        .map_err(|e| anyhow::anyhow!("注册 Slint Wayland 平台失败：{e}"))?;
    Ok(())
}

struct SingleInstance {
    _lock: File,
    sock_path: PathBuf,
}

impl Drop for SingleInstance {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.sock_path);
    }
}

fn try_acquire_instance(dir: &Path) -> Result<Option<(SingleInstance, UnixListener)>> {
    fs::create_dir_all(dir)?;
    let lock_path = dir.join(".instance.lock");
    let sock_path = dir.join(".instance.sock");
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&lock_path)?;
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::WouldBlock {
            if let Ok(mut stream) = UnixStream::connect(&sock_path) {
                let _ = stream.write_all(b"activate\n");
            }
            return Ok(None);
        }
        return Err(err.into());
    }
    let _ = fs::remove_file(&sock_path);
    let listener = UnixListener::bind(&sock_path)?;
    Ok(Some((
        SingleInstance {
            _lock: lock,
            sock_path,
        },
        listener,
    )))
}

pub fn run(service: Arc<Service>) -> Result<ExitCode> {
    let Some((_instance, listener)) = try_acquire_instance(&service.dir())? else {
        return Ok(ExitCode::SUCCESS);
    };

    let geom = service.window_geometry();
    init_desktop_backend(geom.width, geom.height)?;

    let window = AppWindow::new().map_err(|e| anyhow::anyhow!("创建应用窗口失败：{e}"))?;
    window
        .window()
        .set_size(LogicalSize::new(geom.width as f32, geom.height as f32));

    let controller = AppController::new(&window, service.clone());
    controller.wire_callbacks(&window);
    controller.refresh_home();

    // Close guard (unsaved settings prompt + save window size)
    {
        let ctrl = controller.clone();
        window.window().on_close_requested(move || {
            ctrl.update_density();
            if ctrl.active_page() == 6 && ctrl.settings_dirty() {
                ctrl.confirm_unsaved_settings(
                    None,
                    Box::new(|ctrl| {
                        if let Some(win) = ctrl.window() {
                            let _ = win.hide();
                        }
                    }),
                );
                CloseRequestResponse::KeepWindowShown
            } else {
                CloseRequestResponse::HideWindow
            }
        });
    }

    // Listen for secondary instance activation requests
    {
        let weak = window.as_weak();
        std::thread::Builder::new()
            .name("aerobox-ipc".into())
            .spawn(move || {
                use i_slint_backend_winit::WinitWindowAccessor;
                for mut stream in listener.incoming().flatten() {
                    let mut buf = [0u8; 32];
                    if stream.read(&mut buf).is_ok() {
                        let weak = weak.clone();
                        let _ = slint::invoke_from_event_loop(move || {
                            if let Some(win) = weak.upgrade() {
                                let _ = win.show();
                                let _ = win.window().with_winit_window(|ww| {
                                    ww.set_minimized(false);
                                    ww.focus_window();
                                });
                            }
                        });
                    }
                }
            })?;
    }

    // Startup recovery: system proxy + leftover TUN state
    {
        let service_rec = service.clone();
        Service::executor().spawn_blocking(move || {
            let proxy_res = platform::recover_proxy();
            if let Ok(true) = proxy_res {
                service_rec.log("已处理上次会话的系统代理恢复记录");
            }
            if let Err(err) = service_rec.recover_tun_state() {
                service_rec.log_error(format!("{err:#}"));
            }
            AppController::invoke_on_ui(move |ctrl| {
                if let Err(err) = proxy_res {
                    ctrl.show_error("初始化桌面连接失败", &err);
                }
                ctrl.refresh_home();
            });
        });
    }

    // Service change subscription watcher (directly on shared Tokio executor)
    {
        let mut rx = service.subscribe_changes();
        Service::executor().spawn(async move {
            while rx.changed().await.is_ok() {
                AppController::invoke_on_ui(move |ctrl| {
                    let cur_gen = ctrl.service.status().generation;
                    let cur_rev = ctrl.service.subscription_revision();
                    let gen_changed = cur_gen != ctrl.last_gen.replace(cur_gen);
                    let rev_changed = cur_rev != ctrl.last_sub_rev.replace(cur_rev);
                    if ctrl.active_page() == 0 {
                        ctrl.refresh_home();
                    } else if ctrl.active_page() == 1 && (gen_changed || rev_changed) {
                        ctrl.refresh_nodes();
                    } else if ctrl.active_page() == 2 && rev_changed {
                        ctrl.refresh_subscriptions();
                    } else if ctrl.active_page() == 4 && gen_changed {
                        ctrl.refresh_connections(false);
                    }
                });
            }
        });
    }

    // 1-second UI tick timer (Home metrics, Logs refresh, window density/size sync)
    let tick_timer = Timer::default();
    {
        let ctrl = controller.clone();
        tick_timer.start(TimerMode::Repeated, Duration::from_secs(1), move || {
            ctrl.update_density();
            match ctrl.active_page() {
                0 => ctrl.tick_home(),
                5 => ctrl.refresh_logs(false),
                _ => {}
            }
        });
    }

    // Auto-update subscriptions: 5s initial + 60s recurring
    let initial_update_timer = Timer::default();
    {
        let ctrl = controller.clone();
        initial_update_timer.start(TimerMode::SingleShot, Duration::from_secs(5), move || {
            ctrl.run_due_subscription_updates();
        });
    }
    let recurring_update_timer = Timer::default();
    {
        let ctrl = controller.clone();
        recurring_update_timer.start(TimerMode::Repeated, Duration::from_secs(60), move || {
            ctrl.run_due_subscription_updates();
        });
    }

    // Keep timers alive across event loop
    let _timers = (tick_timer, initial_update_timer, recurring_update_timer);

    window
        .run()
        .map_err(|e| anyhow::anyhow!("运行应用主循环失败：{e}"))?;
    Ok(ExitCode::SUCCESS)
}
