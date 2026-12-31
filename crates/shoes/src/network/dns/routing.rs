//! DNS policy and named endpoint resolvers. Policies never fall back to an
//! unrelated resolver after an upstream error, and FakeIP is interception-only.
use super::IpStrategy;
use crate::{
    address::NetLocation,
    config::dns::{DnsRoutingConfig, DomainResolverConfig},
    network::resolver::{DnsExchangeFuture, ResolveFuture, Resolver},
    network::rules::Outcome,
};
use hickory_resolver::proto::{
    op::{Message, Query, ResponseCode},
    rr::{Name, RecordType},
};
use std::{collections::HashMap, io, net::SocketAddr, sync::Arc, time::Instant};

#[derive(Debug)]
pub(super) struct RoutingResolver {
    config: DnsRoutingConfig,
    upstreams: HashMap<String, Arc<dyn Resolver>>,
    cache: Arc<parking_lot::Mutex<super::cache::AnswerCache>>,
}
impl RoutingResolver {
    pub(super) fn new(
        config: DnsRoutingConfig,
        get: impl Fn(&str) -> Option<Arc<dyn Resolver>>,
    ) -> io::Result<Arc<Self>> {
        let mut upstreams = HashMap::new();
        for name in config.dependencies() {
            upstreams.insert(
                name.to_owned(),
                get(name).ok_or_else(|| {
                    crate::network::rules::invalid(format!("DNS upstream '{name}' is not ready"))
                })?,
            );
        }
        Ok(Arc::new(Self {
            config,
            upstreams,
            cache: Default::default(),
        }))
    }
    fn rule(
        &self,
        name: &str,
        kind: RecordType,
        intercepted: bool,
    ) -> Option<&crate::config::dns::DnsRoutingRule> {
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        self.config.rules.iter().find(|rule| {
            (intercepted || !rule.fake_ip)
                && (rule.query_types.is_empty() || rule.query_types.contains(&u16::from(kind)))
                && rule.compiled.as_ref().is_some_and(|p| {
                    (if rule.domain_only {
                        p.evaluate_query_name(&name)
                    } else {
                        p.evaluate(Some(&name), None, 53)
                    }) == Outcome::Match
                })
        })
    }
    pub(super) fn wants_fake(&self, request: &Message) -> bool {
        request.queries.len() == 1
            && self
                .rule(
                    &request.queries[0].name.to_ascii(),
                    request.queries[0].query_type,
                    true,
                )
                .is_some_and(|r| r.fake_ip)
    }
    fn dispatch(
        &self,
        request: Vec<u8>,
        deadline: Option<tokio::time::Instant>,
    ) -> DnsExchangeFuture {
        let parsed = super::message::decode(&request);
        let cache_request = parsed.as_ref().ok().and_then(|message| {
            super::cache::AnswerCache::key(message, &request).map(|key| (key, message.clone()))
        });
        let (upstream, response) = match parsed {
            Ok(message) if message.queries.len() == 1 => {
                let question = &message.queries[0];
                let rule = self.rule(&question.name.to_ascii(), question.query_type, false);
                if let Some(code) = rule.and_then(|r| r.rcode) {
                    (
                        None,
                        Some(
                            super::fake_ip::responder::response(
                                &message,
                                ResponseCode::from(0, code as u8),
                            )
                            .to_vec()
                            .map_err(io::Error::other),
                        ),
                    )
                } else {
                    let name = rule
                        .and_then(|r| r.server.as_ref())
                        .unwrap_or(&self.config.final_server);
                    (Some(self.upstreams[name].clone()), None)
                }
            }
            Ok(message) => (
                None,
                Some(
                    super::fake_ip::responder::response(&message, ResponseCode::FormErr)
                        .to_vec()
                        .map_err(io::Error::other),
                ),
            ),
            Err(error) => (None, Some(Err(error))),
        };
        if let Some(response) = response {
            return Box::pin(async { response });
        }
        let upstream = upstream.unwrap();
        let cache_enabled = crate::runtime::session::dns_cache_enabled();
        if cache_enabled
            && let Some((key, message)) = &cache_request
            && let Some(response) = self
                .cache
                .lock()
                .get(key, message, std::time::Instant::now())
        {
            return Box::pin(async move { Ok(response) });
        }
        let future = match deadline {
            Some(deadline) => upstream.exchange_with_deadline(request, deadline),
            None => upstream.exchange(request),
        };
        let cache = self.cache.clone();
        Box::pin(async move {
            let response = future.await?;
            if cache_enabled && let Some((key, message)) = cache_request {
                cache
                    .lock()
                    .insert(key, &message, &response, std::time::Instant::now());
            }
            Ok(response)
        })
    }
}
impl Resolver for RoutingResolver {
    fn resolves_before_route(&self) -> bool {
        self.config.resolve_before_route
    }
    fn resolve_location(&self, location: &NetLocation) -> ResolveFuture {
        if let Some(address) = location.to_socket_addr_nonblocking() {
            return Box::pin(async move { Ok(vec![address]) });
        }
        let location = location.clone();
        let strategy = self.config.ip_strategy;
        let name = location.address().hostname().unwrap().to_owned();
        let query = |kind| {
            let mut message = Message::query();
            // Only locally generated lookups request recursion. Intercepted
            // requests keep their original flags and raw response semantics.
            message.metadata.recursion_desired = true;
            let parsed = Name::from_ascii(&name).map_err(io::Error::other);
            let selected_rule = self.rule(&name, kind, false);
            let policy_code = selected_rule.and_then(|rule| rule.rcode);
            let upstream = selected_rule
                .map_or(self.config.final_server.as_str(), |rule| {
                    if rule.rcode.is_some() {
                        "policy-response"
                    } else {
                        rule.server.as_deref().unwrap_or(&self.config.final_server)
                    }
                })
                .to_owned();
            let future = match parsed {
                Ok(name) => {
                    message.add_query(Query::query(name, kind));
                    match message.to_vec() {
                        Ok(bytes) => self.dispatch(bytes, None),
                        Err(error) => Box::pin(async move { Err(io::Error::other(error)) })
                            as DnsExchangeFuture,
                    }
                }
                Err(error) => Box::pin(async move { Err(error) }) as DnsExchangeFuture,
            };
            let name = name.clone();
            let port = location.port();
            async move {
                let began = Instant::now();
                let result = future.await.and_then(|bytes| {
                    let message = super::message::decode(&bytes)?;
                    log::debug!(
                        "stage=dns query={name:?} qtype={kind} upstream={upstream:?} rcode={} elapsed_ms={}",
                        message.metadata.response_code,
                        began.elapsed().as_millis()
                    );
                    if message.metadata.response_code != ResponseCode::NoError {
                        if let Some(code) = policy_code {
                            return Err(io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                crate::runtime::diagnostics::DnsPolicyRejection(code),
                            ));
                        }
                        return Err(io::Error::new(
                            io::ErrorKind::NotFound,
                            crate::runtime::diagnostics::DnsResponse(message.metadata.response_code),
                        ));
                    }
                    // Only accept addresses owned by the question or its CNAME chain.
                    // Additional-section glue and HTTPS hints are not lookup answers.
                    let mut allowed = vec![name.trim_end_matches('.').to_ascii_lowercase()];
                    for _ in 0..message.answers.len().min(16) {
                        let mut changed = false;
                        for record in &message.answers {
                            if allowed.iter().any(|allowed_name| {
                                record
                                    .name
                                    .to_ascii()
                                    .trim_end_matches('.')
                                    .eq_ignore_ascii_case(allowed_name)
                            }) && let hickory_resolver::proto::rr::RData::CNAME(cname) =
                                &record.data
                            {
                                let cname = cname
                                    .0
                                    .to_ascii()
                                    .trim_end_matches('.')
                                    .to_ascii_lowercase();
                                if !allowed.contains(&cname) {
                                    allowed.push(cname);
                                    changed = true;
                                }
                            }
                        }
                        if !changed {
                            break;
                        }
                    }
                    let ipv6 = kind == RecordType::AAAA;
                    let addresses: Vec<_> = message
                        .answers
                        .iter()
                        .filter(|record| {
                            allowed.iter().any(|allowed_name| {
                                record
                                    .name
                                    .to_ascii()
                                    .trim_end_matches('.')
                                    .eq_ignore_ascii_case(allowed_name)
                            })
                        })
                        .filter_map(|record| match record.data {
                            hickory_resolver::proto::rr::RData::A(ip) if !ipv6 => {
                                Some(std::net::IpAddr::V4(ip.0))
                            }
                            hickory_resolver::proto::rr::RData::AAAA(ip) if ipv6 => {
                                Some(std::net::IpAddr::V6(ip.0))
                            }
                            _ => None,
                        })
                        .map(|ip| SocketAddr::new(ip, port))
                        .collect();
                    if addresses.is_empty() {
                        return Err(io::Error::new(
                            io::ErrorKind::NotFound,
                            crate::runtime::diagnostics::DnsNoData,
                        ));
                    }
                    Ok(addresses)
                });
                result.map_err(|error| {
                    crate::runtime::diagnostics::context(
                        format!(
                            "stage=dns query={name:?} qtype={kind} upstream={upstream:?} elapsed_ms={}",
                            began.elapsed().as_millis()
                        ),
                        error,
                    )
                })
            }
        };
        let ipv4 = query(RecordType::A);
        let ipv6 = query(RecordType::AAAA);
        Box::pin(async move {
            let (v4, v6) = match strategy {
                IpStrategy::Ipv4Only => (ipv4.await, Ok(Vec::new())),
                IpStrategy::Ipv6Only => (Ok(Vec::new()), ipv6.await),
                _ => tokio::join!(ipv4, ipv6),
            };
            let mut addresses = Vec::new();
            let mut error = None;
            for result in if strategy == IpStrategy::Ipv6ThenIpv4 {
                [v6, v4]
            } else {
                [v4, v6]
            } {
                match result {
                    Ok(ips) => {
                        for ip in ips {
                            if !addresses.contains(&ip) {
                                addresses.push(ip);
                            }
                        }
                    }
                    Err(e) => {
                        // An empty AAAA/NXDOMAIN answer must not hide an A
                        // timeout or SERVFAIL (or the reverse) in diagnostics.
                        if error.as_ref().is_none_or(|previous| {
                            crate::runtime::diagnostics::connection_level(&e)
                                < crate::runtime::diagnostics::connection_level(previous)
                        }) {
                            error = Some(e);
                        }
                    }
                }
            }
            if addresses.is_empty() {
                Err(error.unwrap_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::NotFound,
                        crate::runtime::diagnostics::DnsNoData,
                    )
                }))
            } else {
                Ok(addresses)
            }
        })
    }
    fn exchange(&self, request: Vec<u8>) -> DnsExchangeFuture {
        self.dispatch(request, None)
    }
    fn exchange_with_deadline(
        &self,
        request: Vec<u8>,
        deadline: tokio::time::Instant,
    ) -> DnsExchangeFuture {
        self.dispatch(request, Some(deadline))
    }
    fn retire(&self) {
        self.cache.lock().clear();
        for resolver in self.upstreams.values() {
            resolver.retire();
        }
    }
}

#[derive(Debug)]
struct Scope {
    base: Arc<dyn Resolver>,
    named: HashMap<String, Arc<dyn Resolver>>,
}
pub(super) fn scope(
    base: Arc<dyn Resolver>,
    named: impl Iterator<Item = (String, Arc<dyn Resolver>)>,
) -> Arc<dyn Resolver> {
    Arc::new(Scope {
        base,
        named: named.collect(),
    })
}
impl Resolver for Scope {
    fn resolves_before_route(&self) -> bool {
        self.base.resolves_before_route()
    }
    fn named(&self, name: &str) -> Option<Arc<dyn Resolver>> {
        self.named.get(name).cloned()
    }
    fn resolve_location(&self, location: &NetLocation) -> ResolveFuture {
        self.base.resolve_location(location)
    }
    fn exchange(&self, request: Vec<u8>) -> DnsExchangeFuture {
        self.base.exchange(request)
    }
    fn exchange_with_deadline(
        &self,
        request: Vec<u8>,
        deadline: tokio::time::Instant,
    ) -> DnsExchangeFuture {
        self.base.exchange_with_deadline(request, deadline)
    }
    fn fake_dns_context(&self) -> Option<Arc<super::DnsContext>> {
        self.base.fake_dns_context()
    }
    fn request_timeout(&self) -> Option<std::time::Duration> {
        self.base.request_timeout()
    }
    fn retire(&self) {
        self.base.retire();
    }
}

pub(crate) fn endpoint_resolver(
    base: &Arc<dyn Resolver>,
    config: &DomainResolverConfig,
) -> io::Result<Arc<dyn Resolver>> {
    let inner = base.named(&config.server).ok_or_else(|| {
        crate::network::rules::invalid(format!(
            "domain_resolver '{}' is unavailable",
            config.server
        ))
    })?;
    Ok(Arc::new(Strategy {
        inner,
        strategy: config.ip_strategy,
    }))
}
#[derive(Debug)]
struct Strategy {
    inner: Arc<dyn Resolver>,
    strategy: IpStrategy,
}
impl Resolver for Strategy {
    fn named(&self, name: &str) -> Option<Arc<dyn Resolver>> {
        self.inner.named(name)
    }

    fn resolves_before_route(&self) -> bool {
        self.inner.resolves_before_route()
    }

    fn request_timeout(&self) -> Option<std::time::Duration> {
        self.inner.request_timeout()
    }

    fn retire(&self) {
        self.inner.retire();
    }

    fn fake_dns_context(&self) -> Option<Arc<super::DnsContext>> {
        self.inner.fake_dns_context()
    }

    // The address-family preference applies to resolved socket addresses only.
    // Raw queries (notably HTTPS for ECH) keep the selected resolver's policy,
    // timeout and transport lifecycle, without interpreting or filtering records.
    fn exchange(&self, request: Vec<u8>) -> DnsExchangeFuture {
        self.inner.exchange(request)
    }

    fn exchange_with_deadline(
        &self,
        request: Vec<u8>,
        deadline: tokio::time::Instant,
    ) -> DnsExchangeFuture {
        self.inner.exchange_with_deadline(request, deadline)
    }

    fn resolve_location(&self, location: &NetLocation) -> ResolveFuture {
        let future = self.inner.resolve_location(location);
        let strategy = self.strategy;
        Box::pin(async move {
            let mut addresses = future.await?;
            match strategy {
                IpStrategy::Ipv4Only => addresses.retain(SocketAddr::is_ipv4),
                IpStrategy::Ipv6Only => addresses.retain(SocketAddr::is_ipv6),
                IpStrategy::Ipv6ThenIpv4 => addresses.sort_by_key(SocketAddr::is_ipv4),
                _ => addresses.sort_by_key(SocketAddr::is_ipv6),
            }
            if addresses.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    crate::runtime::diagnostics::DnsNoData,
                ));
            }
            Ok(addresses)
        })
    }
}

#[cfg(test)]
#[path = "routing_endpoint_tests.rs"]
mod endpoint_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    struct NxDomain;
    impl Resolver for NxDomain {
        fn resolve_location(&self, _: &NetLocation) -> ResolveFuture {
            unreachable!()
        }
        fn exchange(&self, request: Vec<u8>) -> DnsExchangeFuture {
            Box::pin(async move {
                let mut answer = super::super::message::decode(&request)?.into_response();
                answer.metadata.response_code = ResponseCode::NXDomain;
                answer.to_vec().map_err(io::Error::other)
            })
        }
    }

    #[derive(Debug)]
    struct PartialFailure {
        failed: RecordType,
        timeout: bool,
    }
    impl Resolver for PartialFailure {
        fn resolve_location(&self, _: &NetLocation) -> ResolveFuture {
            unreachable!()
        }
        fn exchange(&self, request: Vec<u8>) -> DnsExchangeFuture {
            let failed = self.failed;
            let timeout = self.timeout;
            Box::pin(async move {
                let mut answer = super::super::message::decode(&request)?.into_response();
                if answer.queries[0].query_type() == failed {
                    if timeout {
                        return Err(io::ErrorKind::TimedOut.into());
                    }
                    answer.metadata.response_code = ResponseCode::ServFail;
                }
                answer.to_vec().map_err(io::Error::other)
            })
        }
    }

    #[tokio::test]
    async fn empty_address_family_does_not_mask_the_other_familys_failure() {
        for strategy in ["ipv4_then_ipv6", "ipv6_then_ipv4"] {
            for failed in [RecordType::A, RecordType::AAAA] {
                for timeout in [false, true] {
                    let config: DnsRoutingConfig = serde_json::from_value(serde_json::json!({
                        "final_server":"test-upstream", "ip_strategy":strategy, "rules":[]
                    }))
                    .unwrap();
                    let resolver = RoutingResolver::new(config, |_| {
                        Some(Arc::new(PartialFailure { failed, timeout }))
                    })
                    .unwrap();
                    let error = resolver
                        .resolve_location(
                            &NetLocation::from_str("absent.example:443", None).unwrap(),
                        )
                        .await
                        .unwrap_err();
                    assert_eq!(
                        crate::runtime::diagnostics::connection_level(&error),
                        log::Level::Warn,
                        "{error}"
                    );
                    assert_eq!(
                        error.kind(),
                        if timeout {
                            io::ErrorKind::TimedOut
                        } else {
                            io::ErrorKind::NotFound
                        }
                    );
                    assert!(
                        error.to_string().contains(&format!("qtype={failed}")),
                        "{error}"
                    );
                    assert!(!crate::runtime::diagnostics::contains::<
                        crate::runtime::diagnostics::DnsNoData,
                    >(&error));
                }
            }
        }
    }

    #[tokio::test]
    async fn local_reject_is_distinct_from_upstream_nxdomain_and_raw_replies_are_unchanged() {
        for local in [false, true] {
            let mut config: DnsRoutingConfig = serde_json::from_value(serde_json::json!({
                "final_server":"test-upstream", "ip_strategy":"ipv4_only", "rules": if local {
                    serde_json::json!([{"conditions":{"any_destination":true}, "rcode":3}])
                } else { serde_json::json!([]) }
            }))
            .unwrap();
            let mut compiler = crate::network::rules::Compiler::default();
            for rule in &mut config.rules {
                rule.compiled = Some(compiler.compile(rule.conditions.clone()).unwrap());
            }
            let resolver = RoutingResolver::new(config, |_| Some(Arc::new(NxDomain))).unwrap();
            let error = resolver
                .resolve_location(&NetLocation::from_str("blocked.example:443", None).unwrap())
                .await
                .unwrap_err();
            assert_eq!(
                crate::runtime::diagnostics::contains::<
                    crate::runtime::diagnostics::DnsPolicyRejection,
                >(&error),
                local
            );
            assert_eq!(
                error.kind(),
                if local {
                    io::ErrorKind::PermissionDenied
                } else {
                    io::ErrorKind::NotFound
                }
            );
            assert!(error.to_string().contains("stage=dns"));
            if !local {
                assert!(error.to_string().contains("test-upstream"));
            }
            let mut request = Message::query();
            request.metadata.id = 123;
            request.add_query(Query::query(
                Name::from_ascii("blocked.example.").unwrap(),
                RecordType::A,
            ));
            let answer = resolver.exchange(request.to_vec().unwrap()).await.unwrap();
            let answer = super::super::message::decode(&answer).unwrap();
            assert_eq!(answer.metadata.response_code, ResponseCode::NXDomain);
            assert_eq!(answer.metadata.id, 123);
        }
    }
}
