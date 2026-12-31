use super::*;

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_aerobox_core_native_RustCoreNative_nativeTrafficCounters<'local>(
    mut env: EnvUnowned<'local>,
    _: JClass<'local>,
) -> JLongArray<'local> {
    env.with_env(|env| -> jni::errors::Result<JLongArray<'local>> {
        let counters = match runtime().and_then(AndroidRuntime::traffic_counters) {
            Ok(Some(counters)) => counters,
            Ok(None) => return Ok(JLongArray::null()),
            Err(error) => {
                // Null means an inactive session; a real failure must remain an exception.
                env.throw(error.to_string())?;
                return Ok(JLongArray::null());
            }
        };
        let array = JLongArray::new(env, counters.len())?;
        array.set_region(env, 0, &counters)?;
        Ok(array)
    })
    .resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_aerobox_core_native_RustCoreNative_nativeConnections<'local>(
    mut env: EnvUnowned<'local>,
    _: JClass<'local>,
) -> JString<'local> {
    emit_serialized(&mut env, || runtime()?.connections())
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_aerobox_core_native_RustCoreNative_nativeDrainLogs<'local>(
    mut env: EnvUnowned<'local>,
    _: JClass<'local>,
) -> JObjectArray<'local, JString<'local>> {
    env.with_env(
        |env| -> jni::errors::Result<JObjectArray<'local, JString<'local>>> {
            let lines = match crate::drain_logs() {
                Ok(lines) => lines,
                Err(error) => {
                    env.throw(error.to_string())?;
                    return Ok(JObjectArray::<JString>::null());
                }
            };
            let array = JObjectArray::<JString>::new(env, lines.len(), JString::null())?;
            for (index, line) in lines.into_iter().enumerate() {
                let line = env.new_string(line)?;
                array.set_element(env, index, &line)?;
                env.delete_local_ref(line);
            }
            Ok(array)
        },
    )
    .resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}
no_args!(
    Java_com_aerobox_core_native_RustCoreNative_nativeBeginProbe,
    || Ok(json!(runtime()?.begin_probe()?))
);

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_aerobox_core_native_RustCoreNative_nativeCancelProbe<'local>(
    mut env: EnvUnowned<'local>,
    _: JClass<'local>,
    request_id: jlong,
) -> JString<'local> {
    emit(&mut env, || {
        let id = u64::try_from(request_id)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "negative probe ID"))?;
        runtime()?.cancel_probe(id)?;
        Ok(Value::Null)
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_aerobox_core_native_RustCoreNative_nativeCloseConnection<'local>(
    mut env: EnvUnowned<'local>,
    _: JClass<'local>,
    id: JString<'local>,
) -> JString<'local> {
    let id = read_string(&mut env, &id);
    emit(&mut env, || {
        runtime()?.close_connection(&id?)?;
        Ok(Value::Null)
    })
}

no_args!(
    Java_com_aerobox_core_native_RustCoreNative_nativeCloseAllConnections,
    || {
        runtime()?.close_all_connections()?;
        Ok(Value::Null)
    }
);

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_aerobox_core_native_RustCoreNative_nativeUrlTestConfig<'local>(
    mut env: EnvUnowned<'local>,
    _: JClass<'local>,
    request_id: jlong,
    config: JString<'local>,
    name: JString<'local>,
    url: JString<'local>,
    timeout_ms: jlong,
    callbacks: JObject<'local>,
) -> JString<'local> {
    let config = read_string(&mut env, &config);
    let name = read_string(&mut env, &name);
    let url = read_string(&mut env, &url);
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
        let request_id = u64::try_from(request_id)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "negative probe ID"))?;
        let timeout_ms = u64::try_from(timeout_ms)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "negative timeout"))?;
        Ok(json!(runtime()?.urltest_config(
            request_id,
            &config?,
            &name?,
            &url?,
            timeout_ms,
            Some(Arc::new(platform?))
        )?))
    })
}
