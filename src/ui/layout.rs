//! Allocate responsive content when GTK lays it out, without an animation clock.
use super::*;
use gtk::subclass::prelude::*;
use std::cell::OnceCell;

enum Layout {
    Grid {
        card: i32,
        spacing: i32,
        columns: u32,
        responsive: bool,
    },
    Floating(glib::WeakRef<gtk::Box>),
}

mod imp {
    use super::*;

    #[derive(Default)]
    pub struct LayoutSlot {
        pub(super) child: OnceCell<gtk::Widget>,
        pub(super) layout: OnceCell<Layout>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for LayoutSlot {
        const NAME: &'static str = "AeroBoxLayoutSlot";
        type Type = super::LayoutSlot;
        type ParentType = gtk::Widget;

        fn class_init(klass: &mut Self::Class) {
            klass.set_css_name("aerobox-layout-slot");
            klass.set_accessible_role(gtk::AccessibleRole::Presentation);
        }
    }

    impl ObjectImpl for LayoutSlot {
        fn dispose(&self) {
            if let Some(child) = self.child.get()
                && child.parent().is_some()
            {
                child.unparent();
            }
        }
    }

    impl LayoutSlot {
        fn update_columns(&self, width: i32) {
            let Some(Layout::Grid {
                card,
                spacing,
                columns,
                responsive,
            }) = self.layout.get()
            else {
                return;
            };
            if width <= 0 {
                return;
            }
            let grid = self
                .child
                .get()
                .unwrap()
                .downcast_ref::<gtk::FlowBox>()
                .unwrap();
            let scale = if *responsive {
                let font_size = grid
                    .pango_context()
                    .font_description()
                    .map(|font| font.size())
                    .unwrap_or(11 * gtk::pango::SCALE);
                let points = font_size as f32 / gtk::pango::SCALE as f32;
                (points / 11.0).sqrt().clamp(0.85, 1.4)
            } else {
                1.0
            };
            let card = (*card as f32 * scale).round() as i32;
            let gap = (*spacing as f32 * scale).round() as i32;
            let columns = ((width + gap) / (card + gap)).clamp(1, *columns as i32) as u32;
            if grid.max_children_per_line() != columns {
                grid.set_max_children_per_line(columns);
            }
        }
    }

    impl WidgetImpl for LayoutSlot {
        fn focus(&self, direction: gtk::DirectionType) -> bool {
            self.child.get().unwrap().child_focus(direction)
        }

        fn grab_focus(&self) -> bool {
            self.child.get().unwrap().grab_focus()
        }

        fn request_mode(&self) -> gtk::SizeRequestMode {
            self.child.get().unwrap().request_mode()
        }

        fn compute_expand(&self, hexpand: &mut bool, vexpand: &mut bool) {
            let child = self.child.get().unwrap();
            *hexpand = child.compute_expand(gtk::Orientation::Horizontal);
            *vexpand = child.compute_expand(gtk::Orientation::Vertical);
        }

        fn measure(&self, orientation: gtk::Orientation, for_size: i32) -> (i32, i32, i32, i32) {
            if orientation == gtk::Orientation::Vertical {
                self.update_columns(for_size);
            }
            self.child.get().unwrap().measure(orientation, for_size)
        }

        fn size_allocate(&self, width: i32, height: i32, baseline: i32) {
            self.update_columns(width);
            let child = self.child.get().unwrap();
            child.allocate(width, height, baseline, None);
            if let Some(Layout::Floating(body)) = self.layout.get()
                && let Some(body) = body.upgrade()
            {
                // Measure includes button margins. One extra layout pass after
                // a size change reserves the scroll area; idle frames do no work.
                let (_, natural, _, _) = child.measure(gtk::Orientation::Vertical, -1);
                let bottom = natural + 8;
                if body.margin_bottom() != bottom {
                    body.set_margin_bottom(bottom);
                }
            }
        }

        fn snapshot(&self, snapshot: &gtk::Snapshot) {
            self.obj()
                .snapshot_child(self.child.get().unwrap(), snapshot);
        }
    }
}

glib::wrapper! {
    pub struct LayoutSlot(ObjectSubclass<imp::LayoutSlot>)
        @extends gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl LayoutSlot {
    fn new(child: &impl IsA<gtk::Widget>, layout: Layout) -> Self {
        let slot: Self = glib::Object::new();
        slot.imp().layout.set(layout).ok().unwrap();
        slot.imp().child.set(child.as_ref().clone()).unwrap();
        child.as_ref().set_parent(&slot);
        slot
    }
}

pub(super) fn responsive_grid(
    grid: &gtk::FlowBox,
    card: i32,
    spacing: i32,
    columns: u32,
    responsive: bool,
) -> LayoutSlot {
    let slot = LayoutSlot::new(
        grid,
        Layout::Grid {
            card,
            spacing,
            columns,
            responsive,
        },
    );
    slot.set_hexpand(true);
    slot.set_valign(gtk::Align::Start);
    slot
}

pub(super) fn floating_action(body: &gtk::Box, button: &gtk::Button) -> LayoutSlot {
    let slot = LayoutSlot::new(button, Layout::Floating(body.downgrade()));
    slot.set_halign(gtk::Align::End);
    slot.set_valign(gtk::Align::End);
    slot
}
