mod config;
mod platform;
use super::AndroidRuntime;
use jni::sys::{jboolean, jint, jlong};
use jni::{
    EnvUnowned, Outcome,
    objects::{Global, JByteArray, JClass, JLongArray, JObject, JObjectArray, JString, JValue},
};
use platform::AndroidPlatform;
use serde_json::{Value, json};
use shoes::embedding::{
    ConnectionOwner, ConnectionOwnerQuery, PhysicalNetworkSnapshot, Platform, PlatformDnsQuery,
};
use std::{
    io,
    sync::{Arc, OnceLock},
};

fn runtime() -> io::Result<&'static AndroidRuntime> {
    static RUNTIME: OnceLock<Result<AndroidRuntime, String>> = OnceLock::new();
    RUNTIME
        .get_or_init(|| AndroidRuntime::new().map_err(|error| error.to_string()))
        .as_ref()
        .map_err(|error| io::Error::other(error.clone()))
}

fn envelope(result: io::Result<Value>) -> String {
    match result {
        Ok(value) => json!({"ok": true, "value": value}).to_string(),
        Err(error) => {
            json!({"ok": false, "error": error.to_string(), "kind": format!("{:?}", error.kind())})
                .to_string()
        }
    }
}

fn emit<'local>(
    unowned: &mut EnvUnowned<'local>,
    action: impl FnOnce() -> io::Result<Value>,
) -> JString<'local> {
    emit_serialized(unowned, action)
}

fn emit_serialized<'local, T: serde::Serialize>(
    unowned: &mut EnvUnowned<'local>,
    action: impl FnOnce() -> io::Result<T>,
) -> JString<'local> {
    #[derive(serde::Serialize)]
    struct Success<T> {
        ok: bool,
        value: T,
    }
    let text = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(action)) {
        Ok(Ok(value)) => serde_json::to_string(&Success { ok: true, value })
            .unwrap_or_else(|error| envelope(Err(io::Error::other(error)))),
        Ok(Err(error)) => envelope(Err(error)),
        Err(_) => envelope(Err(io::Error::other("native core panicked"))),
    };
    match unowned.with_env(|env| env.new_string(text)).into_outcome() {
        Outcome::Ok(value) => value,
        _ => JString::null(),
    }
}

fn read_string(unowned: &mut EnvUnowned<'_>, value: &JString<'_>) -> io::Result<String> {
    match unowned
        .with_env(|env| value.try_to_string(env))
        .into_outcome()
    {
        Outcome::Ok(value) => Ok(value),
        Outcome::Err(error) => Err(io::Error::other(error.to_string())),
        Outcome::Panic(_) => Err(io::Error::other("JNI string conversion failed")),
    }
}

fn read_optional_string(
    unowned: &mut EnvUnowned<'_>,
    value: &JString<'_>,
) -> io::Result<Option<String>> {
    if value.is_null() {
        return Ok(None);
    }
    read_string(unowned, value).map(Some)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_aerobox_core_native_RustCoreNative_nativeInit<'local>(
    mut env: EnvUnowned<'local>,
    _: JClass<'local>,
    level: JString<'local>,
    storage_directory: JString<'local>,
) -> JString<'local> {
    let level = read_string(&mut env, &level);
    let storage_directory = read_string(&mut env, &storage_directory);
    emit(&mut env, || {
        super::initialize_logs(&level?)?;
        runtime()?.set_storage_directory(std::path::Path::new(&storage_directory?))?;
        Ok(json!({"version": env!("CARGO_PKG_VERSION"), "backend": "shoes-rustcrypto"}))
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_aerobox_core_native_RustCoreNative_nativeStart<'local>(
    mut env: EnvUnowned<'local>,
    _: JClass<'local>,
    config: JString<'local>,
    fd: jint,
    callbacks: JObject<'local>,
) -> JString<'local> {
    let config = read_string(&mut env, &config);
    let platform = match env
        .with_env(|env| -> jni::errors::Result<io::Result<AndroidPlatform>> {
            match AndroidPlatform::new(env, callbacks) {
                Ok(platform) => Ok(Ok(platform)),
                Err(error) => {
                    env.exception_clear();
                    Ok(Err(io::Error::other(error.to_string())))
                }
            }
        })
        .into_outcome()
    {
        Outcome::Ok(platform) => platform,
        Outcome::Err(error) => Err(io::Error::other(error.to_string())),
        Outcome::Panic(_) => Err(io::Error::other("JNI callback conversion failed")),
    };
    emit(&mut env, || {
        runtime()?.start(&config?, (fd >= 0).then_some(fd), Some(Arc::new(platform?)))?;
        Ok(Value::Null)
    })
}

macro_rules! no_args {
    ($name:ident, $action:expr) => {
        #[unsafe(no_mangle)]
        pub extern "system" fn $name<'local>(
            mut env: EnvUnowned<'local>,
            _: JClass<'local>,
        ) -> JString<'local> {
            emit(&mut env, $action)
        }
    };
}
no_args!(
    Java_com_aerobox_core_native_RustCoreNative_nativeStop,
    || {
        runtime()?.stop()?;
        Ok(Value::Null)
    }
);
no_args!(
    Java_com_aerobox_core_native_RustCoreNative_nativeNetworkChanged,
    || {
        runtime()?.network_changed()?;
        Ok(Value::Null)
    }
);
mod observability;
