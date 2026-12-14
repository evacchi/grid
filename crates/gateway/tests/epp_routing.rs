//! With an `epp` block, an llm-d endpoint picker ranks the sites and the gateway dials its first
//! choice. Whatever the picker answers, a request only goes to a site Grid allows, and one the
//! picker cannot answer for still routes.

#[path = "support/http.rs"]
mod http;
#[path = "support/logs.rs"]
mod logs;
#[path = "support/ports.rs"]
mod ports;

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::disallowed_methods,
    reason = "tests; waits poll a deadline with thread::sleep"
)]
mod tests {
    use std::{
        collections::BTreeMap,
        io::{BufRead as _, BufReader, Read as _, Write as _},
        net::TcpStream,
        path::{Path, PathBuf},
        process::{Child, Command, Stdio},
        sync::{
            Arc, Mutex,
            atomic::{AtomicU32, Ordering},
        },
        thread,
        time::{Duration, Instant, SystemTime, UNIX_EPOCH},
    };

    use certs::{CaCert, DEFAULT_TRUST_DOMAIN, GridSpiffeClientVerifier, generate_ca, generate_site_cert};
    use rustls::{
        ServerConfig, ServerConnection, StreamOwned,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject as _},
    };

    use super::{
        http::read_request,
        ports::{bound_listener, free_port},
    };

    /// How long any one expected change may take.
    const DEADLINE: Duration = Duration::from_secs(20);

    const SITES: [&str; 2] = ["east", "west"];

    /// The real endpoint picker's binary and its configuration, for the ignored test.
    const EPP_BIN: &str = "GRID_TEST_EPP_BIN";
    const EPP_CONFIG: &str = "GRID_TEST_EPP_CONFIG";

    #[test]
    fn requests_go_where_the_picker_says_and_it_learns_who_took_them() {
        let epp = StubEpp::start(Answer::Rank("west"));
        let grid = Grid::start("epp-picks", epp.port);
        grid.queue("east").store(3, Ordering::SeqCst);
        grid.gateway
            .eventually("the picker has both sites and east's queue", || {
                epp.bodies("/v1/snapshots").last().is_some_and(|body| {
                    body.contains(r#""namespace":"east","name":"pool-east""#)
                        && body.contains(r#""namespace":"west","name":"pool-west""#)
                        && body.contains(r#""kvCacheUsage":0.5"#)
                        && body.contains(r#""waitingQueueSize":3.0"#)
                })
            });
        grid.until_picked(&epp);

        let before = epp.heads("/v1/classify").len();
        let counts = grid.gateway.split(10, "a prompt");
        assert_eq!(
            counts,
            BTreeMap::from([("west".to_owned(), 10)]),
            "the picker chose west"
        );

        let asked = epp.heads("/v1/classify");
        assert_eq!(asked.len() - before, 10, "each request was asked about once");
        let head = asked.last().expect("asked").to_ascii_lowercase();
        assert!(
            head.starts_with("post /v1/classify/v1/chat/completions?track=true "),
            "asked under the inference path: {head}"
        );
        assert!(head.contains("x-llm-d-allowed-endpoints: "), "{head}");
        assert!(
            head.contains("east/pool-east") && head.contains("west/pool-west"),
            "both sites are allowed: {head}"
        );
        assert!(head.contains("x-llm-d-model-name-rewrite: llama"), "{head}");
        assert!(
            !head.contains("caller-secret"),
            "the caller's credential never reaches the picker: {head}"
        );
        assert!(
            epp.bodies("/v1/classify")
                .last()
                .is_some_and(|body| body.contains("a prompt")),
            "the picker sees the prompt"
        );
        grid.gateway.eventually("every outcome is reported", || {
            epp.bodies("/v1/outcomes/id-1")
                .iter()
                .filter(|body| **body == r#"{"endpoint":{"namespace":"west","name":"pool-west"},"status":200}"#)
                .count()
                >= 10
        });
    }

    #[test]
    fn a_site_grid_does_not_allow_is_never_taken_from_the_picker() {
        let epp = StubEpp::start(Answer::Rank("mars"));
        let grid = Grid::start("epp-unknown", epp.port);
        grid.gateway.eventually("the picker is asked", || {
            grid.gateway.chat("a prompt");
            !epp.heads("/v1/classify").is_empty()
        });
        let counts = grid.gateway.split(10, "a prompt");
        assert!(
            counts.keys().all(|site| SITES.contains(&site.as_str())),
            "Grid picks itself: {counts:?}"
        );
        assert!(
            epp.heads("/v1/outcomes").is_empty(),
            "a choice Grid ignored has no outcome"
        );
    }

    #[test]
    fn requests_route_while_the_picker_refuses_hangs_or_is_gone() {
        let epp = StubEpp::start(Answer::Rank("west"));
        let grid = Grid::start("epp-down", epp.port);
        grid.until_picked(&epp);

        for answer in [Answer::Refuse, Answer::Hang] {
            epp.set(answer);
            let started = Instant::now();
            let counts = grid.gateway.split(20, "a prompt");
            assert!(
                counts.keys().all(|site| SITES.contains(&site.as_str())),
                "every request is served: {counts:?}"
            );
            assert!(
                started.elapsed() < Duration::from_secs(4),
                "{answer:?} costs a request no more than the timeout: {:?}",
                started.elapsed()
            );
        }
        epp.set(Answer::Rank("west"));
        grid.until_picked(&epp);
    }

    /// Run with `GRID_TEST_EPP_BIN` and `GRID_TEST_EPP_CONFIG` naming an llm-d EPP with the
    /// snapshot, classify and outcome APIs, and the configuration it documents for this use.
    #[test]
    #[ignore = "needs an llm-d EPP binary"]
    fn the_real_picker_keeps_a_conversation_until_its_site_fills() {
        let port = free_port();
        let _epp = RealEpp::start(port);
        let grid = Grid::start("epp-real", port);
        for (_, queue) in &grid.sites {
            queue.store(2, Ordering::SeqCst);
        }
        grid.gateway.eventually("the picker answers", || {
            grid.gateway.chat("warm up");
            grid.gateway
                .metric(r#"grid_route_epp_calls_total{call="classify",result="ok"}"#)
                .is_some_and(|answers| answers >= 1.0)
        });

        let mut talk = Talk::start(&grid.gateway, 20);
        let homes = talk.turn();
        assert!(
            homes.iter().any(|site| site == "east") && homes.iter().any(|site| site == "west"),
            "new conversations use both sites: {homes:?}"
        );
        for _ in 0..5 {
            assert_eq!(talk.turn(), homes, "each conversation stays on its site");
        }

        grid.queue("east").store(20, Ordering::SeqCst);
        thread::sleep(Duration::from_secs(3));
        for _ in 0..5 {
            let _moving = talk.turn();
        }
        let moved = talk.turn();
        let on_east = moved.iter().filter(|site| *site == "east").count();
        assert!(on_east <= 2, "east is full, so its conversations leave: {moved:?}");

        grid.queue("east").store(2, Ordering::SeqCst);
        thread::sleep(Duration::from_secs(12));
        let settled = talk.turn();
        for _ in 0..5 {
            assert_eq!(talk.turn(), settled, "none bounces once east recovers");
        }
        assert!(
            grid.gateway
                .metric(r#"grid_route_epp_calls_total{call="outcome",result="error"}"#)
                .is_none_or(|errors| errors < 1.0),
            "every outcome is accepted"
        );
    }

    // ---------------------------------------------------------------------------
    // Test Utilities
    // ---------------------------------------------------------------------------

    /// What the stub picker answers a classify and a snapshot with.
    #[derive(Clone, Copy, Debug)]
    enum Answer {
        /// This site first, and the id `id-1`.
        Rank(&'static str),
        /// An error.
        Refuse,
        /// Nothing, holding the connection.
        Hang,
    }

    /// Every request's head and body.
    type Seen = Arc<Mutex<Vec<(String, String)>>>;

    /// An endpoint picker that answers as told.
    struct StubEpp {
        answer: Arc<Mutex<Answer>>,
        port: u16,
        seen: Seen,
    }

    impl StubEpp {
        fn start(answer: Answer) -> Self {
            let listener = bound_listener();
            let port = listener.local_addr().expect("epp addr").port();
            let (answer, seen) = (Arc::new(Mutex::new(answer)), Seen::default());
            let (answering, recorded) = (Arc::clone(&answer), Arc::clone(&seen));
            thread::spawn(move || {
                for stream in listener.incoming().map_while(Result::ok) {
                    let (answering, recorded) = (Arc::clone(&answering), Arc::clone(&recorded));
                    thread::spawn(move || Self::serve(stream, &answering, &recorded));
                }
            });
            Self { answer, port, seen }
        }

        fn serve(mut stream: TcpStream, answer: &Mutex<Answer>, seen: &Seen) {
            let Ok((head, body)) = read_request(&mut stream) else {
                return;
            };
            let classify = head.contains("/v1/classify");
            seen.lock()
                .expect("seen")
                .push((head, String::from_utf8_lossy(&body).into_owned()));
            let answer = *answer.lock().expect("answer");
            let (status, sent) = match answer {
                Answer::Hang => {
                    thread::sleep(Duration::from_secs(2));
                    return;
                },
                Answer::Refuse => ("500 Internal Server Error", String::new()),
                Answer::Rank(site) if classify => (
                    "200 OK",
                    format!(
                        r#"{{"targetModel":"llama","primaryProfile":"default","outcomeId":"id-1","profiles":{{"default":{{"endpoints":[{{"namespace":"{site}","name":"pool-{site}","rank":0,"score":1}}]}}}}}}"#
                    ),
                ),
                Answer::Rank(_) => ("204 No Content", String::new()),
            };
            let _sent = write!(
                stream,
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sent}",
                sent.len()
            );
        }

        fn set(&self, answer: Answer) {
            *self.answer.lock().expect("answer") = answer;
        }

        /// The heads of the requests whose path starts with `path`.
        fn heads(&self, path: &str) -> Vec<String> {
            self.requests(path).into_iter().map(|(head, _)| head).collect()
        }

        /// The bodies of the requests whose path starts with `path`.
        fn bodies(&self, path: &str) -> Vec<String> {
            self.requests(path).into_iter().map(|(_, body)| body).collect()
        }

        fn requests(&self, path: &str) -> Vec<(String, String)> {
            let line = format!("POST {path}");
            let seen = self.seen.lock().expect("seen");
            seen.iter()
                .filter(|(head, _)| head.starts_with(&line))
                .cloned()
                .collect()
        }
    }

    /// Conversations that grow every turn, as real ones do.
    struct Talk<'grid> {
        gateway: &'grid Gateway,
        prompts: Vec<String>,
        turns: usize,
    }

    impl<'grid> Talk<'grid> {
        fn start(gateway: &'grid Gateway, conversations: usize) -> Self {
            Self {
                gateway,
                prompts: (0..conversations)
                    .map(|id| format!("conversation {id} ").repeat(200))
                    .collect(),
                turns: 0,
            }
        }

        /// One more message in each conversation: the site that answered each.
        fn turn(&mut self) -> Vec<String> {
            self.turns += 1;
            for prompt in &mut self.prompts {
                prompt.push_str(&format!("turn {} ", self.turns).repeat(60));
            }
            let sites = self.prompts.iter().map(|prompt| self.gateway.chat(prompt)).collect();
            // The gateway reports who took a request after answering it.
            thread::sleep(Duration::from_millis(200));
            sites
        }
    }

    /// An llm-d EPP process.
    struct RealEpp(Child);

    impl RealEpp {
        fn start(port: u16) -> Self {
            let var = |name| std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"));
            let child = Command::new(var(EPP_BIN))
                .args(["--tracing=false", "--secure-serving=false", "--enable-classify-api"])
                .args(["--allow-experimental-plugins", "--refresh-metrics-interval=100ms"])
                .arg(format!("--config-file={}", var(EPP_CONFIG)))
                .arg(format!("--metrics-port={port}"))
                .arg(format!("--grpc-port={}", free_port()))
                .arg(format!("--grpc-health-port={}", free_port()))
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn the EPP");
            Self(child)
        }
    }

    impl Drop for RealEpp {
        fn drop(&mut self) {
            let _killed = self.0.kill();
            let _reaped = self.0.wait();
        }
    }

    /// A gateway routing `llama` to two sites whose operators publish the queue set for them.
    struct Grid {
        gateway: Gateway,
        sites: Vec<(&'static str, Arc<AtomicU32>)>,
        work: PathBuf,
    }

    impl Grid {
        fn start(name: &str, epp: u16) -> Self {
            let work = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}", std::process::id()));
            let _cleared = std::fs::remove_dir_all(&work);
            std::fs::create_dir_all(&work).expect("work dir");
            let ca = generate_ca("grid-ca").expect("ca");
            let hub = generate_site_cert(&ca, "hub").expect("hub cert");
            for (key, pem) in [
                ("ca.crt", &ca.cert_pem),
                ("tls.crt", &hub.cert_pem),
                ("tls.key", &hub.key_pem),
            ] {
                std::fs::write(work.join(key), pem).expect("identity file");
            }
            let sites: Vec<_> = SITES.map(|site| (site, Arc::new(AtomicU32::new(0)))).into();
            let peers: Vec<_> = sites
                .iter()
                .map(|(site, queue)| (*site, operator(&ca, site, Arc::clone(queue))))
                .collect();
            let gateway = Gateway::start(&work, &peers, epp);
            Self { gateway, sites, work }
        }

        /// The queue `site`'s operator publishes.
        fn queue(&self, site: &str) -> &AtomicU32 {
            let found = self.sites.iter().find(|(name, _)| *name == site);
            found.map(|(_, queue)| queue.as_ref()).expect("a known site")
        }

        /// Send requests until the picker's choice decides one.
        fn until_picked(&self, epp: &StubEpp) {
            let before = epp.heads("/v1/outcomes").len();
            self.gateway.eventually("the picker decides", || {
                self.gateway.chat("warm up");
                epp.heads("/v1/outcomes").len() > before
            });
        }
    }

    impl Drop for Grid {
        fn drop(&mut self) {
            let _cleaned = std::fs::remove_dir_all(&self.work);
        }
    }

    /// The address of `site`'s operator, publishing `queue` over mutual TLS.
    fn operator(ca: &CaCert, site: &'static str, queue: Arc<AtomicU32>) -> String {
        let identity = generate_site_cert(ca, site).expect("peer cert");
        let chain = CertificateDer::pem_slice_iter(identity.cert_pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .expect("peer chain");
        let key = PrivateKeyDer::from_pem_slice(identity.key_pem.as_bytes()).expect("peer key");
        let provider = rustls::crypto::ring::default_provider();
        let verifier = GridSpiffeClientVerifier::new(
            ca.cert_pem.as_bytes(),
            DEFAULT_TRUST_DOMAIN,
            provider.signature_verification_algorithms,
        )
        .expect("client verifier");
        let config = Arc::new(
            ServerConfig::builder_with_provider(Arc::new(provider))
                .with_safe_default_protocol_versions()
                .expect("versions")
                .with_client_cert_verifier(verifier)
                .with_single_cert(chain, key)
                .expect("server config"),
        );
        let listener = bound_listener();
        let addr = listener.local_addr().expect("peer addr").to_string();
        thread::spawn(move || {
            for (sequence, stream) in (1_u64..).zip(listener.incoming()) {
                let Ok(stream) = stream else { continue };
                let _bounded = stream.set_read_timeout(Some(Duration::from_secs(1)));
                let Ok(conn) = ServerConnection::new(Arc::clone(&config)) else {
                    continue;
                };
                let mut tls = StreamOwned::new(conn, stream);
                if read_request(&mut tls).is_err() {
                    continue;
                }
                let now = SystemTime::now();
                let body = signals(site, queue.load(Ordering::SeqCst), sequence, now);
                let response = format!(
                    "HTTP/1.1 200 OK\r\nDate: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    httpdate::fmt_http_date(now),
                    body.len()
                );
                let _sent = tls.write_all(response.as_bytes()).and_then(|()| tls.flush());
            }
        });
        addr
    }

    /// What `site`'s operator publishes at `now` with `queue` requests waiting.
    fn signals(site: &str, queue: u32, sequence: u64, now: SystemTime) -> String {
        let stamp = now.duration_since(UNIX_EPOCH).map_or(0, |since| since.as_millis());
        let labels = format!(r#"grid_site="{site}",grid_provider="pool-{site}""#);
        let samples: String = [
            ("llm_d_epp_average_queue_size", queue.to_string()),
            ("llm_d_epp_average_running_requests", "1".to_owned()),
            ("llm_d_epp_average_kv_cache_utilization", "0.5".to_owned()),
            ("llm_d_epp_ready_endpoints", "1".to_owned()),
        ]
        .iter()
        .map(|(metric, value)| format!("{metric}{{{labels}}} {value} {stamp}\n"))
        .collect();
        format!(
            "grid_provider_config_generation{{{labels},provider_uid=\"provider-{site}\",publisher_epoch=\"1\",batch_sequence=\"{sequence}\",batch_samples=\"4\"}} 1 {stamp}\n{samples}"
        )
    }

    /// A plain HTTP backend answering 200 with its site name.
    fn backend(site: &'static str) -> u16 {
        let listener = bound_listener();
        let port = listener.local_addr().expect("backend addr").port();
        thread::spawn(move || {
            for mut stream in listener.incoming().map_while(Result::ok) {
                thread::spawn(move || {
                    if read_request(&mut stream).is_err() {
                        return;
                    }
                    let _sent = write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{site}",
                        site.len()
                    );
                });
            }
        });
        port
    }

    /// Collect `pipe`'s lines into `lines` on a background thread.
    fn drain(pipe: impl std::io::Read + Send + 'static, lines: Arc<Mutex<Vec<String>>>) {
        thread::spawn(move || {
            for line in BufReader::new(pipe).lines().map_while(Result::ok) {
                lines.lock().expect("output").push(line);
            }
        });
    }

    struct Gateway {
        admin: u16,
        child: Child,
        listen: u16,
        output: Arc<Mutex<Vec<String>>>,
    }

    impl Gateway {
        /// A gateway asking the picker on port `epp`, polling each operator of `peers`.
        fn start(work: &Path, peers: &[(&str, String)], epp: u16) -> Self {
            let (listen, admin) = (free_port(), free_port());
            let clusters: String = SITES
                .iter()
                .map(|site| {
                    format!(
                        "          - name: pool-{site}\n            endpoints: [\"127.0.0.1:{}\"]\n",
                        backend(site)
                    )
                })
                .collect();
            let config = work.join("praxis.yaml");
            std::fs::write(
                &config,
                format!(
                    "insecure_options:\n  allow_private_endpoints: true\nadmin:\n  metrics_address: \"127.0.0.1:{admin}\"\nlisteners:\n  - name: default\n    address: \"127.0.0.1:{listen}\"\n    filter_chains: [main]\nfilter_chains:\n  - name: main\n    filters:\n      - filter: grid_site_route\n        model_header: X-Model\n        epp: {{address: \"127.0.0.1:{epp}\", push_interval_ms: 200}}\n      - filter: load_balancer\n        clusters:\n{clusters}"
                ),
            )
            .expect("praxis config");
            let path = |key: &str| work.join(key).to_string_lossy().into_owned();
            let candidates = SITES
                .map(|site| {
                    format!(r#"{{"kind":"inference_model","name":"llama","site":"{site}","cluster":"pool-{site}"}}"#)
                })
                .join(",");
            let polled: Vec<String> = peers
                .iter()
                .map(|(site, addr)| {
                    format!(
                        r#"{{"site":"{site}","addr":"{addr}","server_name":"{site}.grid.internal","authority":"{site}.grid.internal","interval_ms":200,"connect_timeout_ms":1000,"request_timeout_ms":1000,"grid_ca_path":"{ca}","client_cert_path":"{cert}","client_key_path":"{key}"}}"#,
                        ca = path("ca.crt"),
                        cert = path("tls.crt"),
                        key = path("tls.key"),
                    )
                })
                .collect();
            let serving = work.join("serving-config.json");
            std::fs::write(
                &serving,
                format!(
                    r#"{{"local_site":"hub","window_secs":60,"load_window_ms":5000,"candidates":[{candidates}],"peers":[{}]}}"#,
                    polled.join(",")
                ),
            )
            .expect("serving config");
            let mut child = Command::new(env!("CARGO_BIN_EXE_grid-gateway"))
                .arg("--config")
                .arg(&config)
                .env("GRID_SERVING_CONFIG", &serving)
                .env("RUST_LOG", "info")
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn gateway");
            let output = Arc::new(Mutex::new(Vec::new()));
            drain(child.stdout.take().expect("stdout"), Arc::clone(&output));
            drain(child.stderr.take().expect("stderr"), Arc::clone(&output));
            let gateway = Self {
                admin,
                child,
                listen,
                output,
            };
            gateway.eventually("the gateway listens", || {
                TcpStream::connect(("127.0.0.1", listen)).is_ok()
            });
            gateway
        }

        /// Send one chat request for `prompt`: the site that served it, or the whole answer.
        fn chat(&self, prompt: &str) -> String {
            let mut stream = TcpStream::connect(("127.0.0.1", self.listen)).expect("connect gateway");
            let body = format!(r#"{{"model":"llama","messages":[{{"role":"user","content":"{prompt}"}}]}}"#);
            write!(
                stream,
                "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nX-Model: llama\r\nAuthorization: Bearer caller-secret\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .expect("send request");
            let mut response = String::new();
            let _read = stream.read_to_string(&mut response);
            match response.split_once("\r\n\r\n") {
                Some((head, site)) if head.starts_with("HTTP/1.1 200") => site.to_owned(),
                _ => response,
            }
        }

        /// Requests per serving site over `count` requests for `prompt`.
        fn split(&self, count: usize, prompt: &str) -> BTreeMap<String, usize> {
            let mut counts = BTreeMap::new();
            for _ in 0..count {
                *counts.entry(self.chat(prompt)).or_default() += 1;
            }
            counts
        }

        /// The value of the admin metrics series that starts with `series`, if it exists.
        fn metric(&self, series: &str) -> Option<f64> {
            let mut stream = TcpStream::connect(("127.0.0.1", self.admin)).ok()?;
            let _sent = stream.write_all(b"GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
            let mut body = String::new();
            let _read = stream.read_to_string(&mut body);
            body.lines()
                .find(|line| line.starts_with(series))
                .and_then(|line| line.rsplit(' ').next())
                .and_then(|value| value.parse().ok())
        }

        /// Wait for `done`, failing after the deadline.
        fn eventually(&self, what: &str, done: impl Fn() -> bool) {
            let deadline = Instant::now() + DEADLINE;
            while !done() {
                let output = || self.output.lock().expect("output").join("\n");
                assert!(
                    Instant::now() < deadline,
                    "timed out waiting for {what}; gateway output:\n{}",
                    output()
                );
                thread::sleep(Duration::from_millis(50));
            }
        }
    }

    impl Drop for Gateway {
        fn drop(&mut self) {
            super::logs::gateway_output_on_failure(&self.output);
            let _killed = self.child.kill();
            let _reaped = self.child.wait();
        }
    }
}
