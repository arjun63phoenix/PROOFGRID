package simulator

import (
	"bytes"
	"crypto/ecdsa"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"proofgrid/internal/pgcrypto"
	"proofgrid/internal/types"
)

// Config configures a simulated fleet of Sentinel and Guard-post nodes.
type Config struct {
	GatewayURL string
	Nodes      int
	EventsEach int
	Interval   time.Duration
	Alg        string // ecdsa-p256 | hmac-sha256
	Scenario   string // normal | demo
}

type simNode struct {
	name   string
	role   string
	alg    string
	priv   *ecdsa.PrivateKey
	pub    string
	secret string
	seq    atomic.Uint64
}

// Report summarizes load and latency measurements.
type Report struct {
	TotalSent   int64   `json:"total_sent"`
	TotalOK     int64   `json:"total_ok"`
	TotalFailed int64   `json:"total_failed"`
	ElapsedSec  float64 `json:"elapsed_sec"`
	EventsPerS  float64 `json:"events_per_sec"`
	P50Ms       float64 `json:"p50_ms"`
	P95Ms       float64 `json:"p95_ms"`
	MaxMs       float64 `json:"max_ms"`
}

// Run executes the simulated fleet against a live Gateway.
func Run(cfg Config) (Report, error) {
	if cfg.Nodes <= 0 {
		cfg.Nodes = 50
	}
	if cfg.EventsEach <= 0 {
		cfg.EventsEach = 10
	}
	if cfg.Alg == "" {
		cfg.Alg = types.AlgECDSAP256
	}

	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			MaxIdleConns:        200,
			MaxIdleConnsPerHost: 200,
		},
	}
	runID := time.Now().UnixMilli() // new node names each run
	nodes := make([]*simNode, 0, cfg.Nodes)
	for i := 1; i <= cfg.Nodes; i++ {
		role := "sentinel"
		prefix := "sim-sentinel"
		if i%3 == 0 {
			role = "guardpost"
			prefix = "sim-guard"
		}
		sn := &simNode{
			name: fmt.Sprintf("%s-%x-%03d", prefix, runID, i),
			role: role,
			alg:  cfg.Alg,
		}
		dev := types.DeviceRecord{
			Node:   sn.name,
			Role:   role,
			Alg:    cfg.Alg,
			Status: "active",
		}
		if cfg.Alg == types.AlgHMAC256 {
			sec, err := pgcrypto.GenerateHMACSecret()
			if err != nil {
				return Report{}, err
			}
			sn.secret = sec
			dev.Secret = sec
		} else {
			pub, privPEM, err := pgcrypto.GenerateECDSAP256()
			if err != nil {
				return Report{}, err
			}
			priv, err := pgcrypto.ParseECDSAPrivateKey(privPEM)
			if err != nil {
				return Report{}, err
			}
			sn.pub = pub
			sn.priv = priv
			dev.PubKey = pub
		}

		b, _ := json.Marshal(dev)
		resp, err := client.Post(cfg.GatewayURL+"/api/devices", "application/json", bytes.NewReader(b))
		if err != nil {
			return Report{}, fmt.Errorf("register %s: %w", sn.name, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode >= 300 {
			return Report{}, fmt.Errorf("register %s status %d", sn.name, resp.StatusCode)
		}
		nodes = append(nodes, sn)
	}

	var mu sync.Mutex
	latenciesMs := make([]float64, 0, cfg.Nodes*cfg.EventsEach)
	var okCount, failCount atomic.Int64

	start := time.Now()
	var wg sync.WaitGroup
	for idx, n := range nodes {
		wg.Add(1)
		go func(nodeIdx int, sn *simNode) {
			defer wg.Done()
			rng := rand.New(rand.NewSource(int64(nodeIdx+1) * 997))
			for step := 1; step <= cfg.EventsEach; step++ {
				evtType, data := pickEvent(sn.role, step, cfg.Scenario, rng)
				seq := sn.seq.Add(1)
				now := time.Now().Unix()
				body := fmt.Sprintf(`{"v":1,"node":%q,"seq":%d,"type":%q,"t_unix":%d,"t_ms":%d,"data":%s}`,
					sn.name, seq, evtType, now, time.Now().UnixMilli()%10000000, data)

				var sig string
				var err error
				if sn.alg == types.AlgHMAC256 {
					sig, err = pgcrypto.SignEventHMAC(sn.secret, body)
				} else {
					sig, err = pgcrypto.SignEventECDSA(sn.priv, body)
				}
				if err != nil {
					failCount.Add(1)
					continue
				}
				envBytes, _ := json.Marshal(types.EventEnvelope{Body: body, Sig: sig})
				t0 := time.Now()
				resp, err := client.Post(cfg.GatewayURL+"/api/events", "application/json", bytes.NewReader(envBytes))
				lat := float64(time.Since(t0).Microseconds()) / 1000.0
				if err != nil {
					failCount.Add(1)
				} else {
					_, _ = io.Copy(io.Discard, resp.Body)
					_ = resp.Body.Close()
					if resp.StatusCode == http.StatusCreated {
						okCount.Add(1)
						mu.Lock()
						latenciesMs = append(latenciesMs, lat)
						mu.Unlock()
					} else {
						failCount.Add(1)
					}
				}
				if cfg.Interval > 0 {
					time.Sleep(cfg.Interval)
				}
			}
		}(idx, n)
	}
	wg.Wait()
	elapsed := time.Since(start).Seconds()
	if elapsed <= 0 {
		elapsed = 0.001
	}

	sort.Float64s(latenciesMs)
	rep := Report{
		TotalSent:   okCount.Load() + failCount.Load(),
		TotalOK:     okCount.Load(),
		TotalFailed: failCount.Load(),
		ElapsedSec:  elapsed,
		EventsPerS:  float64(okCount.Load()) / elapsed,
	}
	if len(latenciesMs) > 0 {
		rep.P50Ms = latenciesMs[len(latenciesMs)/2]
		p95Idx := int(float64(len(latenciesMs)) * 0.95)
		if p95Idx >= len(latenciesMs) {
			p95Idx = len(latenciesMs) - 1
		}
		rep.P95Ms = latenciesMs[p95Idx]
		rep.MaxMs = latenciesMs[len(latenciesMs)-1]
	}
	return rep, nil
}

func pickEvent(role string, step int, scenario string, rng *rand.Rand) (string, string) {
	if scenario == "demo" {
		if role == "sentinel" && step%4 == 2 {
			return types.EventDeauthAlert, `{"state":"ALERT","count":41,"window_s":5,"channel":6}`
		}
		if role == "guardpost" && step%4 == 2 {
			return types.EventCheckIn, `{"tag":"04A1B2C3","guard":"G-01"}`
		}
		if role == "guardpost" && step%4 == 3 {
			return types.EventUnknownTag, `{"tag":"DEADBEEF"}`
		}
	}
	if role == "guardpost" {
		switch step % 3 {
		case 0:
			return types.EventCheckIn, `{"tag":"04A1B2C3","guard":"G-01"}`
		case 1:
			return types.EventCheckOut, `{"tag":"04A1B2C3","guard":"G-01"}`
		default:
			if rng.Intn(5) == 0 {
				return types.EventUnknownTag, `{"tag":"FF001122"}`
			}
			return types.EventHeartbeat, `{"temp_c":25.1}`
		}
	}
	switch step % 4 {
	case 0:
		return types.EventHeartbeat, fmt.Sprintf(`{"temp_c":%.1f,"state":"IDLE"}`, 24.5+rng.Float64()*3.0)
	case 1:
		return types.EventSpectrumSummary, `{"occ_pct":18.4,"peak_ch":37}`
	case 2:
		if rng.Intn(4) == 0 {
			return types.EventDeauthAlert, `{"state":"ALERT","count":32,"window_s":5,"channel":6}`
		}
		return types.EventHeartbeat, `{"temp_c":26.0,"state":"IDLE"}`
	default:
		return types.EventHeartbeat, `{"temp_c":25.4,"state":"IDLE"}`
	}
}
