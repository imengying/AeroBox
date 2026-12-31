use super::*;

impl SocketConnectorImpl {
    pub(super) fn quic(&self) -> std::io::Result<&QuicTransport> {
        match &self.transport {
            TransportConfig::Quic(quic) => Ok(quic),
            TransportConfig::Tcp { .. } => Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "not a QUIC socket connector",
            )),
        }
    }

    pub(super) async fn connect_quic_candidates<T>(
        &self,
        resolver: &Arc<dyn Resolver>,
        address: &ResolvedLocation,
        open: impl AsyncFn(super::super::carrier_dialer::QuicCarrier) -> std::io::Result<T>,
    ) -> std::io::Result<T> {
        let QuicTransport {
            sni_hostname,
            handshake_timeout,
            ech,
            endpoints,
        } = self.quic()?;
        let mut addresses = match address.resolved_addr() {
            Some(address) => vec![address],
            None => resolve_addresses(resolver, address.location()).await?,
        };
        for addr in &addresses {
            crate::network::socket_policy::check_outbound_address(addr.ip())?;
        }
        if address.address().hostname().is_some() {
            addresses.sort_by_key(SocketAddr::is_ipv6);
        }
        let verification_name = address.address().to_string();
        let domain = sni_hostname.as_deref().unwrap_or(&verification_name);
        let mut last_error = std::io::Error::other("no resolved addresses succeeded");
        for address in addresses {
            let mut endpoint = match endpoints.open(self, address) {
                Ok(endpoint) => endpoint,
                Err(error) => {
                    debug!("QUIC socket creation for {address} failed: {error}");
                    last_error = error;
                    continue;
                }
            };
            let deadline = tokio::time::Instant::now() + *handshake_timeout;
            let mut prepared = match ech {
                Some(ech) => Some(
                    tokio::time::timeout_at(deadline, ech.policy.prepare(&ech.base, resolver))
                        .await
                        .map_err(std::io::Error::from)??,
                ),
                None => None,
            };
            let original = prepared.as_ref().map(|prepared| prepared.mode.clone());
            let mut attempt = 0;
            let result = loop {
                let connecting = match (ech, &prepared) {
                    (Some(ech), Some(prepared)) => {
                        endpoint.connect_with(ech.client_config(prepared)?, address, domain)
                    }
                    _ => endpoint.connect(address, domain),
                };
                let result = match connecting {
                    Ok(connecting) => tokio::time::timeout_at(deadline, connecting)
                        .await
                        .map_err(std::io::Error::from)
                        .and_then(|r| r.map_err(std::io::Error::other)),
                    Err(error) => Err(error),
                };
                if result.is_err()
                    && attempt == 0
                    && let (Some(ech), Some(previous)) = (ech, &prepared)
                    && let Some(mode) = previous.retry.take()?
                {
                    prepared = Some(crate::transport::ech::Prepared::new(
                        &ech.base,
                        Arc::new(mode),
                    )?);
                    if matches!(endpoints, QuicEndpoints::Naive(_)) {
                        // A zero-CID endpoint belongs to exactly one QUIC connection,
                        // including an authenticated ECH retry after a failed handshake.
                        endpoint = endpoints.open(self, address)?;
                    }
                    attempt += 1;
                    continue;
                }
                if result.is_ok()
                    && attempt == 1
                    && let (Some(ech), Some(previous), Some(prepared)) = (ech, &original, &prepared)
                {
                    ech.policy.accepted_retry(previous, prepared.mode.clone());
                }
                break result;
            };
            let result = match result {
                Ok(connection) => {
                    open(super::super::carrier_dialer::QuicCarrier {
                        connection,
                        _endpoint: endpoint,
                    })
                    .await
                }
                Err(error) => Err(error),
            };
            match result {
                Ok(result) => return Ok(result),
                Err(error) => {
                    debug!("QUIC connection to {address} failed: {error}");
                    last_error = error;
                }
            }
        }
        Err(last_error)
    }
}
