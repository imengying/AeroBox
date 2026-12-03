// Run only inside test-wayland.sh's private D-Bus session and private IBus bus.
// Feed libpinyin through the context GTK created for a focused GtkEntry. The
// actual GTK IBus module must deliver preedit and commit signals to the entry.
imports.gi.versions.Gtk = '4.0';
imports.gi.versions.IBus = '1.0';
const {Gtk, IBus, GLib} = imports.gi;
const System = imports.system;
if (GLib.getenv('GTK_IM_MODULE') !== 'ibus' ||
    !GLib.getenv('IBUS_ADDRESS')?.includes('/ibus-test.sock'))
    throw new Error('This check requires the isolated IBus test bus');

Gtk.init();
IBus.init();
const loop = GLib.MainLoop.new(null, false);
let failure = null;
const pause = ms => new Promise(resolve => GLib.timeout_add(GLib.PRIORITY_DEFAULT, ms, () => {
    resolve();
    return GLib.SOURCE_REMOVE;
}));
async function until(predicate, description) {
    const deadline = GLib.get_monotonic_time() + 10_000_000;
    while (!predicate()) {
        if (GLib.get_monotonic_time() > deadline)
            throw new Error(`Timed out: ${description}`);
        await pause(25);
    }
}

async function check() {
    const bus = IBus.Bus.new();
    await until(() => bus.is_connected(), 'private IBus connection');
    if (!bus.list_engines().some(engine => engine.get_name() === 'libpinyin'))
        throw new Error('The private IBus daemon has no libpinyin engine');
    if (!bus.set_global_engine('libpinyin'))
        throw new Error('Unable to start private libpinyin engine');
    const entry = new Gtk.Entry();
    const window = new Gtk.Window({title: 'AeroBox isolated Chinese input check', child: entry});
    let sawPreedit = false;
    entry.get_delegate().connect('preedit-changed', (_text, preedit) => {
        if (preedit.length > 0)
            sawPreedit = true;
    });
    window.present();
    entry.grab_focus();
    await until(() => window.is_active, 'keyboard focus in isolated compositor');
    const controllers = entry.get_delegate().observe_controllers();
    let context = null;
    for (let index = 0; index < controllers.get_n_items(); index++) {
        const controller = controllers.get_item(index);
        if (controller instanceof Gtk.EventControllerKey && controller.get_im_context())
            context = controller.get_im_context();
    }
    if (!context || context.get_context_id() !== 'ibus')
        throw new Error('The focused GtkEntry did not create an IBus input context');
    await pause(500);
    const keyboard = window.get_display().get_default_seat().get_keyboard();
    for (const keycode of [57, 31, 43, 38, 32, 65]) { // n, i, h, a, o, Space
        const time = Math.floor(GLib.get_monotonic_time() / 1000) >>> 0;
        context.filter_key(true, window.get_surface(), keyboard, time, keycode, 0, 0);
        await pause(40);
        context.filter_key(false, window.get_surface(), keyboard, time + 40, keycode, 0, 0);
        await pause(40);
    }
    await until(() => entry.get_text() === '你好', 'Chinese text committed through GTK IBus');
    if (!sawPreedit)
        throw new Error('GTK did not receive Chinese composition preedit');
    window.close();
    print('IBus/libpinyin: GTK preedit and Chinese commit passed');
}
check().catch(error => { failure = error; }).finally(() => loop.quit());
loop.run();
if (failure) {
    printerr(`${String(failure)}\n${failure.stack || ''}`);
    System.exit(1);
}
