// Demo server for Grid site routing with an llm-d EPP.
//
// It drives the same multi-turn conversations through two Grid gateways in pool-a,
// one that asks its EPP to rank the sites and one that picks them itself, and streams
// every turn to the browser:
//
//	browser <-SSE- demo server -port-forward-> grid-epp-gateway [praxis | site-epp] --> pool-a, pool-b
//	                     |      -port-forward-> grid-own-gateway [praxis]            --> pool-a, pool-b
//	                     +------ kubectl -----> pause the EPP, restart a site's server
//
// Nothing is kept on disk. The clusters come from setup.sh.
package main

import (
	"bufio"
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math/rand"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed index.html app.js style.css
var staticFS embed.FS

const (
	namespace = "grid-system"
	model     = "Qwen/Qwen3-0.6B"

	// The two gateways the demo compares.
	eppGateway = "grid-epp-gateway"
	ownGateway = "grid-own-gateway"

	// Ports inside the pods.
	listenerPort = 8080
	adminPort    = 9901
	eppPort      = 9090
	serverPort   = 8000

	// A turn that waits longer than this counts as failed.
	turnTimeout = 60 * time.Second

	// Tokens each reply adds to a conversation.
	replyTokens = 24

	// Turns a newly opened page is sent, so it does not start blank.
	replayTurns = 3000
)

// cohort is one gateway and the conversations sent through it.
type cohort struct {
	key     string
	gateway string
}

var cohorts = []cohort{{"epp", eppGateway}, {"own", ownGateway}}

// sites are the clusters, in the order the page shows them.
var sites = []string{"pool-a", "pool-b"}

// ---------------------------------------------------------------------------
// Cluster access
// ---------------------------------------------------------------------------

// cluster runs kubectl against the demo's kind clusters.
type cluster struct {
	kubeconfig string
	prefix     string
}

func (c cluster) kubectl(ctx context.Context, site string, args ...string) ([]byte, error) {
	base := []string{"--kubeconfig", c.kubeconfig, "--context", "kind-" + c.prefix + "-" + site, "-n", namespace}
	out, err := exec.CommandContext(ctx, "kubectl", append(base, args...)...).CombinedOutput()
	if err != nil {
		return out, fmt.Errorf("kubectl %s: %v: %s", strings.Join(args, " "), err, bytes.TrimSpace(out))
	}
	return out, nil
}

// forward keeps a kubectl port-forward to a Deployment alive and knows its local port.
type forward struct {
	mu   sync.RWMutex
	port int
}

var forwardingFrom = regexp.MustCompile(`Forwarding from 127\.0\.0\.1:(\d+)`)

// start forwards target:remote until ctx ends, restarting it whenever the pod goes away.
func (f *forward) start(ctx context.Context, c cluster, site, target string, remote int) {
	go func() {
		for ctx.Err() == nil {
			args := []string{"--kubeconfig", c.kubeconfig, "--context", "kind-" + c.prefix + "-" + site,
				"-n", namespace, "port-forward", "--address", "127.0.0.1", target, fmt.Sprintf(":%d", remote)}
			cmd := exec.CommandContext(ctx, "kubectl", args...)
			stdout, err := cmd.StdoutPipe()
			if err == nil {
				err = cmd.Start()
			}
			if err != nil {
				log.Printf("port-forward %s %s: %v", site, target, err)
				time.Sleep(2 * time.Second)
				continue
			}
			lines := bufio.NewScanner(stdout)
			for lines.Scan() {
				if m := forwardingFrom.FindStringSubmatch(lines.Text()); m != nil {
					port, _ := strconv.Atoi(m[1])
					f.set(port)
				}
			}
			_ = cmd.Wait()
			f.set(0)
			time.Sleep(time.Second)
		}
	}()
}

func (f *forward) set(port int) {
	f.mu.Lock()
	f.port = port
	f.mu.Unlock()
}

// url is the forwarded address, or "" while the forward is down.
func (f *forward) url(path string) string {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if f.port == 0 {
		return ""
	}
	return fmt.Sprintf("http://127.0.0.1:%d%s", f.port, path)
}

// ---------------------------------------------------------------------------
// Turns
// ---------------------------------------------------------------------------

// turn is one request of one conversation, as the page draws it.
type turn struct {
	Cohort       string  `json:"cohort"`
	Lane         int     `json:"lane"`
	Conversation int     `json:"conversation"`
	Turn         int     `json:"turn"`
	Site         string  `json:"site"`
	TTFT         float64 `json:"ttft"`
	PromptTokens int     `json:"promptTokens"`
	CachedTokens int     `json:"cachedTokens"`
	Status       int     `json:"status"`
	Error        string  `json:"error,omitempty"`
	At           int64   `json:"at"`
}

// streamUsage is the part of a streamed chunk the demo reads.
type streamUsage struct {
	Choices []struct {
		Delta struct {
			Content string `json:"content"`
		} `json:"delta"`
	} `json:"choices"`
	Usage *struct {
		PromptTokens        int `json:"prompt_tokens"`
		PromptTokensDetails struct {
			CachedTokens int `json:"cached_tokens"`
		} `json:"prompt_tokens_details"`
	} `json:"usage"`
}

// ask sends one turn and reads the site, the time to first token and the cache hit.
func ask(ctx context.Context, url string, messages []map[string]string) turn {
	var t turn
	body, _ := json.Marshal(map[string]any{
		"model": model, "messages": messages, "max_tokens": replyTokens, "stream": true,
		"stream_options": map[string]bool{"include_usage": true},
	})
	ctx, cancel := context.WithTimeout(ctx, turnTimeout)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")

	start := time.Now()
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Error = err.Error()
		return t
	}
	defer resp.Body.Close()
	t.Status = resp.StatusCode
	t.Site = resp.Header.Get("x-grid-site")
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 200))
		t.Error = strings.TrimSpace(string(msg))
		return t
	}

	lines := bufio.NewScanner(resp.Body)
	for lines.Scan() {
		data, ok := strings.CutPrefix(lines.Text(), "data: ")
		if !ok || data == "[DONE]" {
			continue
		}
		var chunk streamUsage
		if json.Unmarshal([]byte(data), &chunk) != nil {
			continue
		}
		if t.TTFT == 0 && len(chunk.Choices) > 0 && chunk.Choices[0].Delta.Content != "" {
			t.TTFT = time.Since(start).Seconds()
		}
		if chunk.Usage != nil {
			t.PromptTokens = chunk.Usage.PromptTokens
			t.CachedTokens = chunk.Usage.PromptTokensDetails.CachedTokens
		}
	}
	return t
}

// ---------------------------------------------------------------------------
// Load
// ---------------------------------------------------------------------------

// loadSettings is what the page's controls set.
type loadSettings struct {
	Running       bool `json:"running"`
	Conversations int  `json:"conversations"`
	ThinkMs       int  `json:"thinkMs"`
	Words         int  `json:"words"`
	Turns         int  `json:"turns"`
}

// load runs the conversations of both cohorts and publishes each turn.
type load struct {
	mu       sync.Mutex
	settings loadSettings
	lanes    map[string]context.CancelFunc
	gateways map[string]*forward
	publish  func(turn)
}

func (l *load) set(ctx context.Context, s loadSettings) loadSettings {
	l.mu.Lock()
	defer l.mu.Unlock()
	s.Conversations = clamp(s.Conversations, 1, 24)
	s.ThinkMs = clamp(s.ThinkMs, 0, 10000)
	s.Words = clamp(s.Words, 10, 1000)
	s.Turns = clamp(s.Turns, 2, 40)
	l.settings = s

	// Start missing lanes and stop extra ones; a lane keeps its conversation across changes.
	want := map[string]bool{}
	if s.Running {
		for _, c := range cohorts {
			for lane := range s.Conversations {
				want[laneKey(c.key, lane)] = true
			}
		}
	}
	for key, stop := range l.lanes {
		if !want[key] {
			stop()
			delete(l.lanes, key)
		}
	}
	for _, c := range cohorts {
		for lane := range s.Conversations {
			key := laneKey(c.key, lane)
			if want[key] && l.lanes[key] == nil {
				laneCtx, stop := context.WithCancel(ctx)
				l.lanes[key] = stop
				go l.run(laneCtx, c, lane)
			}
		}
	}
	return s
}

func (l *load) current() loadSettings {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.settings
}

// run plays conversations in one lane: the same seed in both cohorts, distinct words in each,
// so the cohorts carry equal load without sharing cached prompts.
func (l *load) run(ctx context.Context, c cohort, lane int) {
	// Lanes start staggered, as users do.
	if !sleep(ctx, time.Duration(lane)*300*time.Millisecond) {
		return
	}
	for conversation := 0; ctx.Err() == nil; conversation++ {
		words := rand.New(rand.NewSource(int64(lane*7919 + conversation)))
		messages := []map[string]string{{"role": "system", "content": c.key + " " + text(words, 2*l.current().Words)}}
		for t := 0; ctx.Err() == nil && t < l.current().Turns; t++ {
			messages = append(messages, map[string]string{"role": "user", "content": text(words, l.current().Words)})
			url := l.gateways[c.key].url("/v1/chat/completions")
			if url == "" {
				sleep(ctx, time.Second)
				t--
				continue
			}
			result := ask(ctx, url, messages)
			if ctx.Err() != nil {
				return
			}
			result.Cohort, result.Lane, result.Conversation, result.Turn = c.key, lane, conversation, t
			result.At = time.Now().UnixMilli()
			l.publish(result)
			messages = append(messages, map[string]string{"role": "assistant", "content": text(words, replyTokens)})
			think := time.Duration(l.current().ThinkMs) * time.Millisecond
			sleep(ctx, think/2+time.Duration(words.Int63n(int64(think)+1)))
		}
	}
}

func laneKey(cohort string, lane int) string { return fmt.Sprintf("%s/%d", cohort, lane) }

func text(r *rand.Rand, words int) string {
	var b strings.Builder
	for i := range words {
		if i > 0 {
			b.WriteByte(' ')
		}
		fmt.Fprintf(&b, "w%d", r.Intn(100000))
	}
	return b.String()
}

func sleep(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}

func clamp(v, lo, hi int) int { return max(lo, min(hi, v)) }

// ---------------------------------------------------------------------------
// Live state
// ---------------------------------------------------------------------------

// siteState is a site's server as its own /metrics reports it.
type siteState struct {
	Up      bool    `json:"up"`
	Running float64 `json:"running"`
	Waiting float64 `json:"waiting"`
	KVCache float64 `json:"kvCache"`
}

// gatewayState is what a gateway's admin metrics say about its picks.
type gatewayState struct {
	Up    bool               `json:"up"`
	Calls map[string]float64 `json:"calls,omitempty"`
	Picks map[string]float64 `json:"picks"`
	Full  map[string]float64 `json:"full"`
}

// state is one poll of everything the page shows besides turns.
type state struct {
	Sites      map[string]siteState    `json:"sites"`
	Gateways   map[string]gatewayState `json:"gateways"`
	EPP        string                  `json:"epp"`
	Load       loadSettings            `json:"load"`
	Restarting map[string]bool         `json:"restarting"`
}

var sample = regexp.MustCompile(`^([a-zA-Z_:][a-zA-Z0-9_:]*)(\{[^}]*\})? ([^ ]+)`)

// metrics reads a Prometheus text page into name{labels} -> value.
func metrics(ctx context.Context, url string) (map[string]float64, error) {
	if url == "" {
		return nil, errors.New("not forwarded")
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	out := map[string]float64{}
	lines := bufio.NewScanner(resp.Body)
	lines.Buffer(make([]byte, 1<<20), 1<<20)
	for lines.Scan() {
		if m := sample.FindStringSubmatch(lines.Text()); m != nil {
			if v, err := strconv.ParseFloat(m[3], 64); err == nil {
				out[m[1]+m[2]] = v
			}
		}
	}
	return out, lines.Err()
}

// label is the value of key in a {labels} block, or "".
func label(series, key string) string {
	_, rest, ok := strings.Cut(series, key+`="`)
	if !ok {
		return ""
	}
	value, _, _ := strings.Cut(rest, `"`)
	return value
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

// demo holds the forwards, the load and the browsers listening.
type demo struct {
	cluster    cluster
	gateways   map[string]*forward
	admin      map[string]*forward
	servers    map[string]*forward
	load       *load
	mu         sync.Mutex
	listeners  map[chan []byte]struct{}
	eppPaused  bool
	restarting map[string]bool
	recent     [][]byte // turn events a new browser is sent first
}

func (d *demo) broadcast(kind string, v any) {
	payload, _ := json.Marshal(v)
	msg := []byte(fmt.Sprintf("event: %s\ndata: %s\n\n", kind, payload))
	d.mu.Lock()
	defer d.mu.Unlock()
	if kind == "turn" {
		d.recent = append(d.recent, msg)
		if len(d.recent) > replayTurns {
			d.recent = d.recent[len(d.recent)-replayTurns:]
		}
	}
	for ch := range d.listeners {
		select {
		case ch <- msg:
		default: // A slow browser misses a frame rather than stalling the load.
		}
	}
}

func (d *demo) poll(ctx context.Context) {
	for range time.Tick(time.Second) {
		s := state{Sites: map[string]siteState{}, Gateways: map[string]gatewayState{}, Load: d.load.current()}
		for _, site := range sites {
			m, err := metrics(ctx, d.servers[site].url("/metrics"))
			ss := siteState{Up: err == nil}
			for series, v := range m {
				switch {
				case strings.HasPrefix(series, "vllm:num_requests_running"):
					ss.Running = v
				case strings.HasPrefix(series, "vllm:num_requests_waiting"):
					ss.Waiting = v
				case strings.HasPrefix(series, "vllm:kv_cache_usage_perc"):
					ss.KVCache = v
				}
			}
			s.Sites[site] = ss
		}
		for _, c := range cohorts {
			m, err := metrics(ctx, d.admin[c.key].url("/metrics"))
			gs := gatewayState{Up: err == nil, Calls: map[string]float64{}, Picks: map[string]float64{}, Full: map[string]float64{}}
			for series, v := range m {
				switch {
				case strings.HasPrefix(series, "grid_route_epp_calls_total"):
					gs.Calls[label(series, "call")+"/"+label(series, "result")] = v
				case strings.HasPrefix(series, "grid_route_selections_total"):
					gs.Picks[label(series, "path")] = v
				case strings.HasPrefix(series, "grid_route_site_full{"):
					gs.Full[label(series, "site")] = v
				}
			}
			s.Gateways[c.key] = gs
		}
		d.mu.Lock()
		s.EPP = map[bool]string{false: "running", true: "paused"}[d.eppPaused]
		s.Restarting = map[string]bool{}
		for site, on := range d.restarting {
			s.Restarting[site] = on
		}
		d.mu.Unlock()
		d.broadcast("state", s)
	}
}

func (d *demo) events(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	ch := make(chan []byte, 256)
	d.mu.Lock()
	d.listeners[ch] = struct{}{}
	replay := slices.Clone(d.recent)
	d.mu.Unlock()
	// A reloaded page picks up where it was.
	for _, msg := range replay {
		_, _ = w.Write(msg)
	}
	flusher.Flush()
	defer func() {
		d.mu.Lock()
		delete(d.listeners, ch)
		d.mu.Unlock()
	}()
	for {
		select {
		case <-r.Context().Done():
			return
		case msg := <-ch:
			_, _ = w.Write(msg)
			flusher.Flush()
		}
	}
}

// pauseEPP stops or resumes the EPP process beside the EPP gateway. Its gateway keeps
// serving: it waits out its EPP timeout, then picks sites itself.
func (d *demo) pauseEPP(ctx context.Context, pause bool) error {
	signal := map[bool]string{true: "STOP", false: "CONT"}[pause]
	_, err := d.cluster.kubectl(ctx, "pool-a", "exec", "deploy/"+eppGateway, "-c", "praxis", "--",
		"sh", "-c", "kill -"+signal+" $(pidof epp)")
	if err == nil {
		d.mu.Lock()
		d.eppPaused = pause
		d.mu.Unlock()
	}
	return err
}

// restartServer restarts a site's model server, which empties its KV cache.
func (d *demo) restartServer(site string) {
	d.mu.Lock()
	if d.restarting[site] {
		d.mu.Unlock()
		return
	}
	d.restarting[site] = true
	d.mu.Unlock()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		if _, err := d.cluster.kubectl(ctx, site, "rollout", "restart", "deploy/vcr-1"); err != nil {
			log.Print(err)
		} else if _, err := d.cluster.kubectl(ctx, site, "rollout", "status", "deploy/vcr-1", "--timeout=170s"); err != nil {
			log.Print(err)
		}
		d.mu.Lock()
		d.restarting[site] = false
		d.mu.Unlock()
	}()
}

func main() {
	addr := flag.String("addr", "127.0.0.1:8095", "address for the demo page")
	kubeconfig := flag.String("kubeconfig", os.Getenv("KUBECONFIG"), "the demo clusters' kubeconfig")
	prefix := flag.String("prefix", "", "the kind cluster name prefix setup.sh printed")
	flag.Parse()
	if *kubeconfig == "" || *prefix == "" {
		log.Fatal("--kubeconfig and --prefix are required")
	}

	ctx := context.Background()
	d := &demo{
		cluster:    cluster{kubeconfig: *kubeconfig, prefix: *prefix},
		gateways:   map[string]*forward{},
		admin:      map[string]*forward{},
		servers:    map[string]*forward{},
		listeners:  map[chan []byte]struct{}{},
		restarting: map[string]bool{},
	}
	for _, c := range cohorts {
		d.gateways[c.key], d.admin[c.key] = &forward{}, &forward{}
		d.gateways[c.key].start(ctx, d.cluster, "pool-a", "deploy/"+c.gateway, listenerPort)
		d.admin[c.key].start(ctx, d.cluster, "pool-a", "deploy/"+c.gateway, adminPort)
	}
	for _, site := range sites {
		d.servers[site] = &forward{}
		d.servers[site].start(ctx, d.cluster, site, "deploy/vcr-1", serverPort)
	}
	d.load = &load{lanes: map[string]context.CancelFunc{}, gateways: d.gateways, publish: func(t turn) { d.broadcast("turn", t) }}
	d.load.set(ctx, loadSettings{Conversations: 8, ThinkMs: 1000, Words: 150, Turns: 12})
	// The EPP may still be paused from an earlier run of this server.
	if err := d.pauseEPP(ctx, false); err != nil {
		log.Printf("resume EPP: %v", err)
	}
	go d.poll(ctx)

	mux := http.NewServeMux()
	mux.Handle("/", http.FileServerFS(staticFS))
	mux.HandleFunc("GET /api/events", d.events)
	mux.HandleFunc("POST /api/load", func(w http.ResponseWriter, r *http.Request) {
		var s loadSettings
		if err := json.NewDecoder(r.Body).Decode(&s); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(d.load.set(ctx, s))
	})
	mux.HandleFunc("POST /api/epp/{action}", func(w http.ResponseWriter, r *http.Request) {
		if err := d.pauseEPP(r.Context(), r.PathValue("action") == "pause"); err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
		}
	})
	mux.HandleFunc("POST /api/sites/{site}/restart", func(w http.ResponseWriter, r *http.Request) {
		site := r.PathValue("site")
		if !slices.Contains(sites, site) {
			http.Error(w, "unknown site", http.StatusNotFound)
			return
		}
		d.restartServer(site)
	})

	log.Printf("demo on http://%s", *addr)
	srv := &http.Server{Addr: *addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	log.Fatal(srv.ListenAndServe())
}
