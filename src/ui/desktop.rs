use super::*;

/// Follow GNOME preferences directly. Bindings live as long as GtkSettings does.
pub(super) fn follow_settings() {
    let settings = gtk::Settings::default().expect("GTK settings");
    let desktop = gio::Settings::new("org.gnome.desktop.interface");
    desktop
        .bind("font-name", &settings, "gtk-font-name")
        .get_only()
        .build();
    desktop
        .bind("text-scaling-factor", &settings, "gtk-xft-dpi")
        .get_only()
        .mapping(|value, _| {
            value
                .get::<f64>()
                .map(|scale| ((96.0 * 1024.0 * scale).round() as i32).to_value())
        })
        .build();
    gio::Settings::new("org.gnome.desktop.wm.preferences")
        .bind("button-layout", &settings, "gtk-decoration-layout")
        .get_only()
        .build();
}

/// GTK key controllers own IM contexts; IBus in turn retains the client widget.
/// Detach the client when a dialog leaves the widget tree so that cycle cannot
/// keep closed editors and their buffers alive. Mapping reconnects the context
/// if the same dialog is subsequently shown again.
pub(super) fn manage_input_contexts(window: &impl IsA<gtk::Window>) {
    let window = window.as_ref();
    window.connect_map(|window| set_input_clients(window.upcast_ref(), true));
    window.connect_unmap(|window| set_input_clients(window.upcast_ref(), false));
    window.connect_unrealize(|window| set_input_clients(window.upcast_ref(), false));
}

pub(super) fn release_input_contexts(widget: &impl IsA<gtk::Widget>) {
    set_input_clients(widget.as_ref(), false);
}

fn set_input_clients(widget: &gtk::Widget, attached: bool) {
    let controllers = widget.observe_controllers();
    for index in 0..controllers.n_items() {
        if let Some(controller) = controllers
            .item(index)
            .and_downcast::<gtk::EventControllerKey>()
            && let Some(context) = controller.im_context()
        {
            if !attached {
                context.reset();
                context.focus_out();
            }
            context.set_client_widget(attached.then_some(widget));
        }
    }
    let mut child = widget.first_child();
    while let Some(current) = child {
        child = current.next_sibling();
        set_input_clients(&current, attached);
    }
}
