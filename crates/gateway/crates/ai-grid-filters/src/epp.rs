//! Asks an llm-d endpoint picker (EPP) which site takes a request.
//!
//! Grid decides which sites a request may go to and dials the chosen one. The EPP only ranks:
//! it holds the prefix index and weighs load, so it needs every site's load pushed to it and
//! the outcome of each routed request reported back.
//!
//! ```text
//! feed thread   --POST /v1/snapshots-->          EPP    sites and load, every push_interval_ms
//! request       --POST /v1/classify/<path>-->    EPP    the body and the sites it may go to
//! response      --POST /v1/outcomes/<id>-->      EPP    the site that took it
//! ```
//!
//! Every failure means no answer, and the filter then picks the site itself.

use std::{
    collections::{BTreeSet, HashMap},
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use http::{HeaderName, HeaderValue, Request, StatusCode, header::CONTENT_TYPE};
use http_body_util::{BodyExt as _, Full, Limited};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::TokioExecutor,
};
use praxis_filter::FilterError;
use serde::{Deserialize, Serialize};
use tokio::sync::oneshot;

use crate::{control::Tuning, descriptor::CapabilityKind, signals::llm_d::PoolLoad, snapshot::RouteSnapshot};

/// Receives the full set of sites.
const SNAPSHOT_PATH: &str = "/v1/snapshots";

/// Prefixes the inference path of the request to rank sites for.
const CLASSIFY_PATH: &str = "/v1/classify";

/// Prefixes the id a classify answer carries.
const OUTCOME_PATH: &str = "/v1/outcomes";

/// Asks classify for an outcome id.
const TRACK_QUERY: &str = "track=true";

/// Lists the endpoints a request may go to, as `namespace/name`.
const ALLOWED_ENDPOINTS_HEADER: HeaderName = HeaderName::from_static("x-llm-d-allowed-endpoints");

/// Names the model, in place of the one in the body.
const MODEL_HEADER: HeaderName = HeaderName::from_static("x-llm-d-model-name-rewrite");

/// The snapshot payload version the EPP accepts.
const SNAPSHOT_VERSION: u32 = 1;

/// Largest EPP answer read.
const MAX_ANSWER: usize = 1 << 20;

/// How often the feed looks for an EPP while none is configured.
const IDLE: Duration = Duration::from_secs(1);

/// The `epp` block of `grid_site_route`.
#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EppSettings {
    /// The EPP's metrics address. Loopback only: its API takes prompts and has no authentication.
    address: SocketAddr,

    /// Longest a request waits for the EPP before Grid picks the site itself, milliseconds.
    #[serde(default = "default_timeout_ms")]
    timeout_ms: u64,

    /// How often every site's load is pushed, milliseconds.
    #[serde(default = "default_push_interval_ms")]
    push_interval_ms: u64,
}

/// Default for [`EppSettings::timeout_ms`].
const fn default_timeout_ms() -> u64 {
    50
}

/// Default for [`EppSettings::push_interval_ms`].
const fn default_push_interval_ms() -> u64 {
    1_000
}

impl EppSettings {
    /// Refuse an address off this host and a zero duration.
    fn validate(&self) -> Result<(), String> {
        if !self.address.ip().is_loopback() {
            return Err(format!("epp.address {} is not a loopback address", self.address));
        }
        if self.timeout_ms == 0 || self.push_interval_ms == 0 {
            return Err("epp.timeout_ms and epp.push_interval_ms must be greater than zero".to_owned());
        }
        Ok(())
    }
}

/// A site's pool as the EPP knows it: the site is the namespace, the backend cluster the name.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct Endpoint {
    /// The site.
    #[serde(rename = "namespace")]
    pub(crate) site: Arc<str>,
    /// The backend cluster.
    #[serde(rename = "name")]
    pub(crate) cluster: Arc<str>,
}

/// One request to rank sites for.
pub(crate) struct Ask<'req> {
    /// The inference path.
    pub(crate) path: &'req str,
    /// The model Grid routes by.
    pub(crate) model: &'req str,
    /// The body as it will be sent.
    pub(crate) body: Bytes,
}

/// The EPP's answer: its sites, best first, and the id to report the outcome under.
#[derive(Debug, Eq, PartialEq)]
pub(crate) struct Ranking {
    /// The sites, best first.
    pub(crate) sites: Vec<Endpoint>,
    /// The id, `None` when the EPP tracks no outcome.
    pub(crate) outcome: Option<String>,
}

/// The classify answer, with the fields Grid reads.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Classified {
    /// The profile that decides.
    primary_profile: String,
    /// The endpoints of each profile.
    profiles: HashMap<String, Profile>,
    /// The id for the outcome.
    outcome_id: Option<String>,
}

/// One scheduling profile's result.
#[derive(Deserialize)]
struct Profile {
    /// The endpoints, best first.
    endpoints: Vec<Endpoint>,
}

/// The body of an outcome report.
#[derive(Serialize)]
struct Outcome<'req> {
    /// The site that took the request.
    endpoint: &'req Endpoint,
    /// The status it answered with.
    status: u16,
}

/// The full set of sites pushed to the EPP.
#[derive(Debug, Serialize)]
struct Sites {
    /// [`SNAPSHOT_VERSION`].
    version: u32,
    /// Every site, whatever it serves.
    endpoints: Vec<SiteEntry>,
}

/// One site and its load.
#[derive(Debug, Serialize)]
pub(crate) struct SiteEntry {
    /// The site.
    #[serde(flatten)]
    endpoint: Endpoint,
    /// Whether the site can take requests.
    phase: Phase,
    /// The site's load, with nothing for a site not measured.
    metrics: PoolLoad,
}

/// Whether a site can take requests.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
enum Phase {
    /// It can.
    Available,
    /// It is down. Still sent, or the EPP would forget which prompts it holds.
    Unavailable,
}

/// Every site of `snapshot` once, with the load `load` reads for it.
pub(crate) fn site_entries(snapshot: &RouteSnapshot, load: impl Fn(&Endpoint) -> PoolLoad) -> Vec<SiteEntry> {
    let mut seen = BTreeSet::new();
    snapshot
        .candidates
        .iter()
        .zip(&snapshot.scores)
        .filter(|(candidate, _)| candidate.kind == CapabilityKind::InferenceModel)
        .filter(|(candidate, _)| seen.insert((Arc::clone(&candidate.site), Arc::clone(&candidate.cluster))))
        .map(|(candidate, score)| {
            let endpoint = Endpoint {
                site: Arc::clone(&candidate.site),
                cluster: Arc::clone(&candidate.cluster),
            };
            SiteEntry {
                // Demotion scores a candidate NaN.
                phase: if score.is_nan() {
                    Phase::Unavailable
                } else {
                    Phase::Available
                },
                metrics: load(&endpoint),
                endpoint,
            }
        })
        .collect()
}

/// Which EPP call a metric counts.
#[derive(Clone, Copy, Debug)]
enum Call {
    /// Ranking sites for a request.
    Classify,
    /// Reporting where a request went.
    Outcome,
    /// Pushing the sites and their load.
    Snapshot,
}

impl Call {
    /// The metric label.
    const fn as_str(self) -> &'static str {
        match self {
            Self::Classify => "classify",
            Self::Outcome => "outcome",
            Self::Snapshot => "snapshot",
        }
    }

    /// Count `result`, and log why it failed.
    fn record<T>(self, result: &Result<T, CallError>) {
        let label = if result.is_ok() { "ok" } else { "error" };
        metrics::counter!("grid_route_epp_calls_total", "call" => self.as_str(), "result" => label).increment(1);
        if let Err(error) = result {
            tracing::debug!(call = self.as_str(), %error, "grid_site_route: EPP call failed");
        }
    }
}

/// Why an EPP call gave no answer.
type CallError = Box<dyn std::error::Error + Send + Sync>;

/// The HTTP client of one runtime: pooled connections live on the runtime that opened them.
#[derive(Clone, Debug)]
struct Http {
    /// The pooled client.
    client: Client<HttpConnector, Full<Bytes>>,
    /// Where the EPP listens and how long to wait for it.
    settings: EppSettings,
}

impl Http {
    /// A client for `settings`, connecting on first use.
    fn new(settings: EppSettings) -> Self {
        Self {
            client: Client::builder(TokioExecutor::new()).build_http(),
            settings,
        }
    }

    /// POST `body` to `target` and read a successful answer whole, within the timeout.
    async fn post(
        &self,
        target: &str,
        headers: impl IntoIterator<Item = (HeaderName, HeaderValue)>,
        body: Bytes,
    ) -> Result<Bytes, CallError> {
        let mut request = Request::post(format!("http://{}{target}", self.settings.address)).body(Full::new(body))?;
        request
            .headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        request.headers_mut().extend(headers);

        let answer = async {
            let response = self.client.request(request).await?;
            let status = response.status();
            if !status.is_success() {
                return Err(CallError::from(format!("the EPP answered {status}")));
            }
            Ok(Limited::new(response.into_body(), MAX_ANSWER)
                .collect()
                .await?
                .to_bytes())
        };
        tokio::time::timeout(Duration::from_millis(self.settings.timeout_ms), answer).await?
    }
}

/// The EPP the filter asks.
#[derive(Debug)]
pub(crate) struct Epp {
    /// The request path's client.
    http: Http,
    /// Whether the last push succeeded, so a hung EPP stops costing every request the timeout.
    live: AtomicBool,
}

impl Epp {
    /// The EPP at `settings`, unused until the first push reaches it.
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] when a setting is out of range.
    pub(crate) fn new(settings: EppSettings) -> Result<Self, FilterError> {
        settings.validate()?;
        Ok(Self {
            http: Http::new(settings),
            live: AtomicBool::new(false),
        })
    }

    /// The `allowed` sites for `ask`, best first, or `None` when the EPP gave no answer.
    pub(crate) async fn rank(&self, ask: Ask<'_>, allowed: &[Endpoint]) -> Option<Ranking> {
        if !self.live.load(Ordering::Relaxed) {
            return None;
        }
        let result = self.classify(ask, allowed).await;
        Call::Classify.record(&result);
        result.ok()
    }

    /// Ask the EPP to rank the `allowed` sites.
    async fn classify(&self, ask: Ask<'_>, allowed: &[Endpoint]) -> Result<Ranking, CallError> {
        let names: Vec<String> = allowed
            .iter()
            .map(|endpoint| format!("{}/{}", endpoint.site, endpoint.cluster))
            .collect();
        let headers = [
            (ALLOWED_ENDPOINTS_HEADER, HeaderValue::from_str(&names.join(","))?),
            (MODEL_HEADER, HeaderValue::from_str(ask.model)?),
        ];
        let target = format!("{CLASSIFY_PATH}{}?{TRACK_QUERY}", ask.path.trim_end_matches('/'));
        let answer = self.http.post(&target, headers, ask.body).await?;

        let mut classified: Classified = serde_json::from_slice(&answer)?;
        let profile = classified
            .profiles
            .remove(&classified.primary_profile)
            .ok_or("the primary profile ranked no site")?;
        Ok(Ranking {
            sites: profile.endpoints,
            outcome: classified.outcome_id,
        })
    }

    /// Tell the EPP that `endpoint` took the request `id`, so it learns where the prompt is.
    pub(crate) async fn report(&self, id: &str, endpoint: &Endpoint, status: StatusCode) {
        let result = self.send_outcome(id, endpoint, status).await;
        Call::Outcome.record(&result);
    }

    /// Send the outcome of the request `id`.
    async fn send_outcome(&self, id: &str, endpoint: &Endpoint, status: StatusCode) -> Result<(), CallError> {
        let body = serde_json::to_vec(&Outcome {
            endpoint,
            status: status.as_u16(),
        })?;
        self.http.post(&format!("{OUTCOME_PATH}/{id}"), [], body.into()).await?;
        Ok(())
    }

    /// Push `endpoints` over the feed's own client.
    async fn push(&self, http: &Http, endpoints: Vec<SiteEntry>) {
        let result = Self::send_sites(http, endpoints).await;
        Call::Snapshot.record(&result);

        let live = result.is_ok();
        if self.live.swap(live, Ordering::Relaxed) == live {
            return;
        }
        if live {
            tracing::info!("grid_site_route: the EPP has the sites; it ranks them from now on");
        } else {
            tracing::warn!("grid_site_route: the EPP takes no snapshot; Grid picks sites itself");
        }
    }

    /// Send the full set of sites.
    async fn send_sites(http: &Http, endpoints: Vec<SiteEntry>) -> Result<(), CallError> {
        let body = serde_json::to_vec(&Sites {
            version: SNAPSHOT_VERSION,
            endpoints,
        })?;
        http.post(SNAPSHOT_PATH, [], body.into()).await?;
        Ok(())
    }
}

/// Push `sites` to the EPP `tuning` names, for as long as the returned sender lives.
///
/// The tuning is read every time: the filter that sets it is built after this starts, and is
/// rebuilt when its block changes.
pub(crate) fn spawn_feed(
    tuning: Arc<Tuning>,
    sites: impl Fn() -> Vec<SiteEntry> + Send + 'static,
) -> std::io::Result<oneshot::Sender<()>> {
    let (stop, mut stopped) = oneshot::channel();
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let feed = async move {
        let mut current: Option<(Arc<Epp>, Http)> = None;
        loop {
            let wanted = tuning.epp();
            if !same(wanted.as_ref(), current.as_ref().map(|(fed, _)| fed)) {
                current = wanted.map(|epp| {
                    let http = Http::new(epp.http.settings);
                    (epp, http)
                });
            }

            let mut wait = IDLE;
            if let Some((epp, http)) = &current {
                epp.push(http, sites()).await;
                wait = Duration::from_millis(http.settings.push_interval_ms);
            }
            if tokio::time::timeout(wait, &mut stopped).await.is_ok() {
                return;
            }
        }
    };
    std::thread::Builder::new()
        .name("grid-epp".to_owned())
        .spawn(move || runtime.block_on(feed))?;
    Ok(stop)
}

/// Whether both name the same EPP, or both none.
fn same(left: Option<&Arc<Epp>>, right: Option<&Arc<Epp>>) -> bool {
    match (left, right) {
        (Some(left), Some(right)) => Arc::ptr_eq(left, right),
        (None, None) => true,
        _ => false,
    }
}

#[cfg(test)]
#[expect(clippy::expect_used, clippy::indexing_slicing, reason = "tests")]
mod tests {
    use super::*;
    use crate::descriptor::{CandidateConfig, RouteCandidate, validate_candidates};

    #[test]
    fn a_site_is_sent_once_and_a_down_one_stays_listed() {
        let mut snapshot = RouteSnapshot::from_static(
            candidates(&[("llama", "east"), ("granite", "east"), ("llama", "west")]),
            Arc::from("east"),
        );
        snapshot.scores[2] = f64::NAN;

        let entries = site_entries(&snapshot, |_| PoolLoad {
            waiting_queue_size: Some(0.5),
            ..PoolLoad::default()
        });
        let sent = serde_json::to_value(&entries).expect("serializes");
        assert_eq!(
            sent,
            serde_json::json!([
                {
                    "namespace": "east", "name": "pool-east",
                    "phase": "Available", "metrics": {"waitingQueueSize": 0.5},
                },
                {
                    "namespace": "west", "name": "pool-west",
                    "phase": "Unavailable", "metrics": {"waitingQueueSize": 0.5},
                },
            ]),
            "one entry per pool, whatever models it serves"
        );
    }

    #[test]
    fn zero_durations_are_refused() {
        for yaml in [
            "{address: '127.0.0.1:1', timeout_ms: 0}",
            "{address: '127.0.0.1:1', push_interval_ms: 0}",
        ] {
            let settings: EppSettings = serde_yaml::from_str(yaml).expect("parses");
            assert!(settings.validate().is_err(), "{yaml}");
        }
    }

    // ---------------------------------------------------------------------------
    // Test Utilities
    // ---------------------------------------------------------------------------

    /// A candidate for each `(model, site)`.
    fn candidates(served: &[(&str, &str)]) -> Vec<RouteCandidate> {
        let configs = served
            .iter()
            .map(|(model, site)| {
                let config = serde_json::json!({
                    "kind": "inference_model", "name": model, "site": site, "cluster": format!("pool-{site}"),
                });
                serde_json::from_value::<CandidateConfig>(config).expect("a candidate")
            })
            .collect();
        validate_candidates(configs).expect("valid candidates")
    }
}
