use super::*;

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_aerobox_core_native_RustCoreNative_nativeCheck<'local>(
    mut env: EnvUnowned<'local>,
    _: JClass<'local>,
    config: JString<'local>,
) -> JString<'local> {
    let config = read_string(&mut env, &config);
    emit(&mut env, || runtime()?.check_details(&config?))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_aerobox_core_native_RustCoreNative_nativeTunOptions<'local>(
    mut env: EnvUnowned<'local>,
    _: JClass<'local>,
    config: JString<'local>,
) -> JString<'local> {
    let config = read_string(&mut env, &config);
    emit(&mut env, || AndroidRuntime::tun_options(&config?))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_aerobox_core_native_RustCoreNative_nativeValidateRuleSetFile<
    'local,
>(
    mut env: EnvUnowned<'local>,
    _: JClass<'local>,
    path: JString<'local>,
) -> JString<'local> {
    let path = read_string(&mut env, &path);
    emit(&mut env, || {
        shoes::network::rule_set::validate_file(std::path::Path::new(&path?), true)?;
        Ok(Value::Null)
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_aerobox_core_native_RustCoreNative_nativeParseSubscription<
    'local,
>(
    mut env: EnvUnowned<'local>,
    _: JClass<'local>,
    content: JString<'local>,
    strip_local_paths: jboolean,
    now_millis: jlong,
    tz_offset_secs: jint,
) -> JString<'local> {
    let content = read_string(&mut env, &content);
    emit(&mut env, || {
        crate::parse_subscription(&content?, strip_local_paths, now_millis, tz_offset_secs)
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_aerobox_core_native_RustCoreNative_nativeParseSubscriptionMetadata<
    'local,
>(
    mut env: EnvUnowned<'local>,
    _: JClass<'local>,
    source: JString<'local>,
    source_url: JString<'local>,
    headers_json: JString<'local>,
) -> JString<'local> {
    let source = read_string(&mut env, &source);
    let source_url = read_optional_string(&mut env, &source_url);
    let headers_json = read_optional_string(&mut env, &headers_json);
    emit(&mut env, || {
        crate::parse_subscription_metadata(
            &source?,
            source_url?.as_deref(),
            headers_json?.as_deref(),
        )
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_aerobox_core_native_RustCoreNative_nativeIsValidRemoteSubscriptionUrl<
    'local,
>(
    mut env: EnvUnowned<'local>,
    _: JClass<'local>,
    url: JString<'local>,
) -> JString<'local> {
    let url = read_string(&mut env, &url);
    emit(&mut env, || {
        Ok(json!(
            aerobox_subscription::metadata::is_valid_remote_https_url(&url?)
        ))
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_aerobox_core_native_RustCoreNative_nativeDeriveSubscriptionName<
    'local,
>(
    mut env: EnvUnowned<'local>,
    _: JClass<'local>,
    url: JString<'local>,
) -> JString<'local> {
    let url = read_string(&mut env, &url);
    emit(&mut env, || {
        Ok(json!(
            aerobox_subscription::metadata::derive_subscription_name(&url?)
        ))
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_aerobox_core_native_RustCoreNative_nativeParseDnsServer<'local>(
    mut env: EnvUnowned<'local>,
    _: JClass<'local>,
    address: JString<'local>,
    mode: JString<'local>,
) -> JString<'local> {
    let address = read_string(&mut env, &address);
    let mode = read_string(&mut env, &mode);
    emit(&mut env, || crate::parse_dns_server(&address?, &mode?))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_aerobox_core_native_RustCoreNative_nativeParseXhttpExtra<'local>(
    mut env: EnvUnowned<'local>,
    _: JClass<'local>,
    raw: JString<'local>,
    strict: jboolean,
) -> JString<'local> {
    let raw = read_string(&mut env, &raw);
    emit(&mut env, || {
        Ok(json!(crate::parse_xhttp_extra(&raw?, strict)?))
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_aerobox_core_native_RustCoreNative_nativeParseDuration<'local>(
    mut env: EnvUnowned<'local>,
    _: JClass<'local>,
    raw: JString<'local>,
    mode: JString<'local>,
) -> JString<'local> {
    let raw = read_string(&mut env, &raw);
    let mode = read_string(&mut env, &mode);
    emit(&mut env, || {
        Ok(json!(crate::parse_duration(&raw?, &mode?)?))
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_aerobox_core_native_RustCoreNative_nativeValidateVlessEncryption<
    'local,
>(
    mut env: EnvUnowned<'local>,
    _: JClass<'local>,
    raw: JString<'local>,
) -> JString<'local> {
    let raw = read_string(&mut env, &raw);
    emit(&mut env, || {
        crate::validate_vless_encryption(&raw?)?;
        Ok(json!(true))
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_aerobox_core_native_RustCoreNative_nativeParseSip003Option<
    'local,
>(
    mut env: EnvUnowned<'local>,
    _: JClass<'local>,
    raw: JString<'local>,
    name: JString<'local>,
) -> JString<'local> {
    let raw = read_string(&mut env, &raw);
    let name = read_string(&mut env, &name);
    emit(&mut env, || {
        Ok(json!(crate::parse_sip003_option(&raw?, &name?)?))
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_aerobox_core_native_RustCoreNative_nativeBuildProxyOutbound<
    'local,
>(
    mut env: EnvUnowned<'local>,
    _: JClass<'local>,
    flat_node_json: JString<'local>,
    dns_direct_tag: JString<'local>,
) -> JString<'local> {
    let flat_node_json = read_string(&mut env, &flat_node_json);
    let dns_direct_tag = read_string(&mut env, &dns_direct_tag);
    emit(&mut env, || {
        crate::build_proxy_outbound(&flat_node_json?, &dns_direct_tag?)
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_aerobox_core_native_RustCoreNative_nativeParseCanonicalOutbounds<
    'local,
>(
    mut env: EnvUnowned<'local>,
    _: JClass<'local>,
    content: JString<'local>,
) -> JString<'local> {
    let content = read_string(&mut env, &content);
    emit(&mut env, || {
        Ok(aerobox_config::flat_node::parse_canonical_outbounds(
            &content?,
        ))
    })
}
