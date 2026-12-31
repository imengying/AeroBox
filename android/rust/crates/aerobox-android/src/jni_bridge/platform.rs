use super::*;

pub(super) struct AndroidPlatform {
    vm: jni::JavaVM,
    callbacks: Global<JObject<'static>>,
    system_dns: bool,
}
impl AndroidPlatform {
    pub(super) fn new(env: &mut jni::Env<'_>, callbacks: JObject<'_>) -> jni::errors::Result<Self> {
        // A JNI failure must not silently select a different DNS transport.
        let system_dns = env
            .call_method(
                &callbacks,
                jni::jni_str!("supportsSystemDns"),
                jni::jni_sig!("()Z"),
                &[],
            )?
            .z()?;
        Ok(Self {
            vm: env.get_java_vm()?,
            callbacks: env.new_global_ref(callbacks)?,
            system_dns,
        })
    }
}
impl Platform for AndroidPlatform {
    fn connection_owner(&self, query: ConnectionOwnerQuery) -> io::Result<Option<ConnectionOwner>> {
        query.validate()?;
        let json = self
            .vm
            .attach_current_thread(
                |env: &mut jni::Env| -> jni::errors::Result<Option<String>> {
                    let source = env.new_string(query.source.ip().to_string())?;
                    let destination = env.new_string(query.destination.ip().to_string())?;
                    let value = env
                        .call_method(
                            &self.callbacks,
                            jni::jni_str!("connectionOwner"),
                            jni::jni_sig!(
                                "(ILjava/lang/String;ILjava/lang/String;I)Ljava/lang/String;"
                            ),
                            &[
                                JValue::Int(query.ip_protocol.into()),
                                JValue::Object(&source),
                                JValue::Int(query.source.port().into()),
                                JValue::Object(&destination),
                                JValue::Int(query.destination.port().into()),
                            ],
                        )?
                        .l()?;
                    if value.is_null() {
                        return Ok(None);
                    }
                    let value = env.cast_local::<JString>(value)?;
                    let length = env
                        .call_method(&value, jni::jni_str!("length"), jni::jni_sig!("()I"), &[])?
                        .i()?;
                    if !(0..=32768).contains(&length) {
                        return Ok(None);
                    }
                    Ok(Some(value.try_to_string(env)?))
                },
            )
            .map_err(|error| io::Error::other(error.to_string()))?;
        match json {
            Some(json) => ConnectionOwner::from_json(&json),
            None => Ok(None),
        }
    }

    fn supports_system_dns(&self) -> bool {
        self.system_dns
    }

    fn exchange_system_dns(
        self: Arc<Self>,
        query: PlatformDnsQuery,
    ) -> shoes::network::resolver::DnsExchangeFuture {
        Box::pin(crate::system_dns::exchange(self, query))
    }

    fn protect(&self, fd: i32) -> io::Result<()> {
        let allowed = self
            .vm
            .attach_current_thread(|env: &mut jni::Env| -> jni::errors::Result<bool> {
                env.call_method(
                    &self.callbacks,
                    jni::jni_str!("protect"),
                    jni::jni_sig!("(I)Z"),
                    &[JValue::Int(fd)],
                )?
                .z()
            })
            .map_err(|error| io::Error::other(error.to_string()))?;
        if allowed {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "VpnService.protect returned false",
            ))
        }
    }
    fn physical_networks(&self) -> io::Result<PhysicalNetworkSnapshot> {
        let json = self
            .vm
            .attach_current_thread(|env: &mut jni::Env| -> jni::errors::Result<String> {
                let value = env
                    .call_method(
                        &self.callbacks,
                        jni::jni_str!("physicalNetworks"),
                        jni::jni_sig!("()Ljava/lang/String;"),
                        &[],
                    )?
                    .l()?;
                env.cast_local::<JString>(value)?.try_to_string(env)
            })
            .map_err(|error| io::Error::other(error.to_string()))?;
        PhysicalNetworkSnapshot::from_json(&json)
    }

    fn protect_on_network(&self, fd: i32, generation: u64, handle: u64) -> io::Result<()> {
        let allowed = self
            .vm
            .attach_current_thread(|env: &mut jni::Env| -> jni::errors::Result<bool> {
                env.call_method(
                    &self.callbacks,
                    jni::jni_str!("protectOnNetwork"),
                    jni::jni_sig!("(IJJ)Z"),
                    &[
                        JValue::Int(fd),
                        // JNI Long preserves all 64 bits; Kotlin treats identifiers
                        // as unsigned when encoding JSON and comparing sort order.
                        JValue::Long(generation as jlong),
                        JValue::Long(handle as jlong),
                    ],
                )?
                .z()
            })
            .map_err(|error| io::Error::other(error.to_string()))?;
        if allowed {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "platform refused physical-network socket protection",
            ))
        }
    }

    fn dns_servers(&self) -> io::Result<Vec<std::net::SocketAddr>> {
        let json = self
            .vm
            .attach_current_thread(|env: &mut jni::Env| -> jni::errors::Result<String> {
                let value = env
                    .call_method(
                        &self.callbacks,
                        jni::jni_str!("dnsServers"),
                        jni::jni_sig!("()Ljava/lang/String;"),
                        &[],
                    )?
                    .l()?;
                env.cast_local::<JString>(value)?.try_to_string(env)
            })
            .map_err(|error| io::Error::other(error.to_string()))?;
        let values: Vec<String> = serde_json::from_str(&json).map_err(io::Error::other)?;
        values
            .into_iter()
            .map(|address| {
                address
                    .parse()
                    .or_else(|_| {
                        address
                            .parse::<std::net::IpAddr>()
                            .map(|ip| std::net::SocketAddr::new(ip, 53))
                    })
                    .map_err(|error| {
                        io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!("invalid physical DNS address: {error}"),
                        )
                    })
            })
            .collect()
    }
}

impl crate::system_dns::DnsCallbacks for AndroidPlatform {
    fn start(&self, id: u64, query: &PlatformDnsQuery) -> io::Result<()> {
        self.vm
            .attach_current_thread(|env: &mut jni::Env| -> jni::errors::Result<()> {
                let bytes = env.byte_array_from_slice(&query.message)?;
                env.call_method(
                    &self.callbacks,
                    jni::jni_str!("startDnsQuery"),
                    jni::jni_sig!("(JJJ[B)V"),
                    &[
                        JValue::Long(id as jlong),
                        JValue::Long(query.network.generation as jlong),
                        JValue::Long(query.network.handle as jlong),
                        JValue::Object(&bytes),
                    ],
                )?
                .v()
            })
            .map_err(|error| io::Error::other(error.to_string()))
    }

    fn cancel(&self, id: u64) {
        let result =
            self.vm
                .attach_current_thread(|env: &mut jni::Env| -> jni::errors::Result<()> {
                    env.call_method(
                        &self.callbacks,
                        jni::jni_str!("cancelDnsQuery"),
                        jni::jni_sig!("(J)V"),
                        &[JValue::Long(id as jlong)],
                    )?
                    .v()
                });
        if let Err(error) = result {
            log::debug!("platform DNS cancellation failed: {error}");
        }
    }
}

/// Completion is deliberately independent of AndroidRuntime and its lifecycle
/// locks; Android may invoke this before startDnsQuery returns on the same thread.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_aerobox_core_native_RustCoreNative_nativeDnsQueryComplete<
    'local,
>(
    mut unowned: EnvUnowned<'local>,
    _: JClass<'local>,
    id: jlong,
    answer: JByteArray<'local>,
    rcode: jint,
    errno: jint,
    message: JString<'local>,
) {
    let result = unowned
        .with_env(|env| -> jni::errors::Result<io::Result<Vec<u8>>> {
            Ok((|| -> io::Result<Vec<u8>> {
                if !answer.is_null() {
                    let length = answer.len(env).map_err(io::Error::other)?;
                    if !(12..=65535).contains(&length) || errno != 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid platform DNS completion",
                        ));
                    }
                    // The actual packet (including extended RCODE) is authoritative.
                    return env.convert_byte_array(&answer).map_err(io::Error::other);
                }
                let detail = if message.is_null() {
                    "Android DNS query failed".to_owned()
                } else {
                    let length = env
                        .call_method(&message, jni::jni_str!("length"), jni::jni_sig!("()I"), &[])
                        .and_then(|value| value.i())
                        .map_err(io::Error::other)?;
                    if !(0..=4096).contains(&length) {
                        "Android DNS error message too long".to_owned()
                    } else {
                        message.try_to_string(env).map_err(io::Error::other)?
                    }
                };
                let kind = if errno > 0 {
                    io::Error::from_raw_os_error(errno).kind()
                } else {
                    io::ErrorKind::InvalidData
                };
                Err(io::Error::new(
                    kind,
                    format!("{detail} (errno={errno}, rcode={rcode})"),
                ))
            })())
        })
        .into_outcome();
    let result = match result {
        Outcome::Ok(result) => result,
        Outcome::Err(error) => Err(io::Error::other(error.to_string())),
        Outcome::Panic(_) => Err(io::Error::other("platform DNS completion panicked")),
    };
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        crate::system_dns::complete(id as u64, result);
    }));
}
