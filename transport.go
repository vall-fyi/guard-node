package main

// The connection to Guard. Preferably one WebSocket (wss://…/ws); where a network or proxy blocks WebSockets, HTTPS long
// polling (POST /node/v1/connect, /node/v1/poll, /node/v1/send) carries the same messages. Both honour HTTPS_PROXY.
//   node → {type:"hello", token, name, version, hostname, perspective, caps}   ← {type:"hello.ack", ok, nodeId, limits, latest} | error
//   ← {type:"job", job}                       node → {type:"result", jobId, …}
//   node → {type:"ping", load, …}             ← {type:"pong"}
//   ← {type:"config", limits, latest}         ← {type:"close", code, reason} (long polling: the server ends the session)

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
)

type session interface {
	send(ctx context.Context, m M) error
	recv(ctx context.Context) (M, error)
	close(reason string)
	kind() string
}

// closedErr: Guard ended the connection with a code (4001 unknown/revoked credential, 4003 wrong scope: don't retry).
type closedErr struct {
	code   int
	reason string
}

func (e closedErr) Error() string { return fmt.Sprintf("closed by Guard (%d %s)", e.code, e.reason) }

// ---- WebSocket ----

type wsSession struct {
	c  *websocket.Conn
	mu sync.Mutex
}

func dialWS(ctx context.Context) (session, error) {
	u := "ws" + strings.TrimPrefix(cfg.Base, "http") + "/ws"
	dctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	c, res, err := websocket.Dial(dctx, u, &websocket.DialOptions{HTTPClient: guardClient, HTTPHeader: http.Header{"User-Agent": {"vall-guard-node/" + version}}})
	if err != nil {
		if res != nil {
			return nil, fmt.Errorf("websocket refused (HTTP %d)", res.StatusCode)
		}
		return nil, err
	}
	c.SetReadLimit(8 << 20)
	return &wsSession{c: c}, nil
}

func (s *wsSession) kind() string { return "websocket" }
func (s *wsSession) send(ctx context.Context, m M) error {
	b, _ := json.Marshal(m)
	s.mu.Lock()
	defer s.mu.Unlock()
	wctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	return s.c.Write(wctx, websocket.MessageText, b)
}
func (s *wsSession) recv(ctx context.Context) (M, error) {
	for {
		_, b, err := s.c.Read(ctx)
		if err != nil {
			if code := websocket.CloseStatus(err); code >= 4000 {
				var ce websocket.CloseError
				errors.As(err, &ce)
				return nil, closedErr{int(code), ce.Reason}
			}
			return nil, err
		}
		var m M
		if json.Unmarshal(b, &m) == nil {
			return m, nil
		}
	}
}
func (s *wsSession) close(reason string) { _ = s.c.Close(websocket.StatusNormalClosure, reason) }

// ---- HTTPS long polling ----

type pollSession struct {
	key, id string
	mu      sync.Mutex
	inbox   []M
	wake    chan struct{}
	done    chan struct{}
	once    sync.Once
}

func pollPost(ctx context.Context, key, session, path string, body any, wait time.Duration) (int, []M, error) {
	b, _ := json.Marshal(body)
	rctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	req, _ := http.NewRequestWithContext(rctx, "POST", cfg.Base+path, bytes.NewReader(b))
	req.Header.Set("content-type", "application/json")
	req.Header.Set("authorization", "Bearer "+key)
	req.Header.Set("user-agent", "vall-guard-node/"+version)
	if session != "" {
		req.Header.Set("x-guard-session", session)
	}
	res, err := guardClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer res.Body.Close()
	var j struct {
		Session  string `json:"session"`
		Messages []M    `json:"messages"`
	}
	_ = json.NewDecoder(io.LimitReader(res.Body, 8<<20)).Decode(&j)
	if j.Session != "" {
		j.Messages = append([]M{{"type": "session", "id": j.Session}}, j.Messages...)
	}
	return res.StatusCode, j.Messages, nil
}

func dialPoll(ctx context.Context, key string, hello M) (session, error) {
	code, msgs, err := pollPost(ctx, key, "", "/node/v1/connect", hello, 30*time.Second)
	if err != nil {
		return nil, err
	}
	if code != 200 || len(msgs) == 0 || msgs[0]["type"] != "session" {
		return nil, fmt.Errorf("long polling refused (HTTP %d)", code)
	}
	s := &pollSession{key: key, id: fmt.Sprint(msgs[0]["id"]), wake: make(chan struct{}, 1), done: make(chan struct{})}
	s.push(msgs[1:])
	return s, nil
}

func (s *pollSession) kind() string { return "long polling" }
func (s *pollSession) push(ms []M) {
	if len(ms) == 0 {
		return
	}
	s.mu.Lock()
	s.inbox = append(s.inbox, ms...)
	s.mu.Unlock()
	select {
	case s.wake <- struct{}{}:
	default:
	}
}
func (s *pollSession) send(ctx context.Context, m M) error {
	code, replies, err := pollPost(ctx, s.key, s.id, "/node/v1/send", M{"messages": []M{m}}, 90*time.Second)
	if err != nil {
		return err
	}
	if code != 200 {
		return fmt.Errorf("send refused (HTTP %d)", code)
	}
	s.push(replies)
	return nil
}
func (s *pollSession) recv(ctx context.Context) (M, error) {
	for {
		s.mu.Lock()
		if len(s.inbox) > 0 {
			m := s.inbox[0]
			s.inbox = s.inbox[1:]
			s.mu.Unlock()
			if m["type"] == "close" {
				code, _ := m["code"].(float64)
				reason, _ := m["reason"].(string)
				return nil, closedErr{int(code), reason}
			}
			return m, nil
		}
		s.mu.Unlock()
		select {
		case <-s.done:
			return nil, errors.New("session closed")
		case <-ctx.Done():
			return nil, ctx.Err()
		default:
		}
		code, msgs, err := pollPost(ctx, s.key, s.id, "/node/v1/poll", M{}, 45*time.Second)
		if err != nil {
			return nil, err
		}
		if code == 410 || code == 401 {
			return nil, fmt.Errorf("session ended (HTTP %d)", code)
		}
		if code != 200 {
			return nil, fmt.Errorf("poll refused (HTTP %d)", code)
		}
		s.push(msgs)
	}
}
func (s *pollSession) close(string) { s.once.Do(func() { close(s.done) }) }

// ---- the connection loop ----

type worker struct {
	mu     sync.Mutex
	queue  []Job
	active int
	sess   atomic.Pointer[session]
	ctx    context.Context
}

func (w *worker) add(j Job) {
	w.mu.Lock()
	w.queue = append(w.queue, j)
	w.mu.Unlock()
	w.pump()
}

func (w *worker) idle() bool { w.mu.Lock(); defer w.mu.Unlock(); return w.active == 0 && len(w.queue) == 0 }

func (w *worker) pump() {
	w.mu.Lock()
	defer w.mu.Unlock()
	for w.active < max(1, limits().Jobs) && len(w.queue) > 0 {
		job := w.queue[0]
		w.queue = w.queue[1:]
		w.active++
		go func() {
			t0 := time.Now()
			out := func() (out M) {
				defer func() {
					if r := recover(); r != nil {
						out = M{"error": fmt.Sprint("node error: ", r)}
					}
				}()
				return runJob(w.ctx, job)
			}()
			host := job.Host
			if job.DNS != nil {
				host = job.DNS.Domain
			}
			logf("job done", "job", job.ID, "host", host, "ports", len(job.Ports), "ms", time.Since(t0).Milliseconds(), "error", out["error"])
			out["type"], out["jobId"] = "result", job.ID
			if s := w.sess.Load(); s != nil {
				if err := (*s).send(w.ctx, out); err != nil {
					logf("couldn't report a result", "job", job.ID, "error", err.Error())
				}
			}
			w.mu.Lock()
			w.active--
			w.mu.Unlock()
			w.pump()
		}()
	}
}

func (w *worker) stats() M {
	w.mu.Lock()
	active, queued := w.active, len(w.queue)
	w.mu.Unlock()
	st := sysStats()
	st["type"], st["active"], st["queued"] = "ping", active, queued
	return st
}

// loop connects, runs, and reconnects with backoff until ctx ends. Return codes: see run.
func loop(ctx context.Context, key string) int {
	host, _ := os.Hostname()
	hello := M{"type": "hello", "token": key, "name": cfg.Name, "version": version, "hostname": host, "perspective": cfg.Perspective, "caps": caps}
	w := &worker{ctx: ctx}
	backoff := time.Second
	wsFails := 0
	for ctx.Err() == nil {
		usePoll := cfg.Transport == "poll" || (cfg.Transport == "auto" && wsFails >= 2)
		var s session
		var err error
		if usePoll {
			s, err = dialPoll(ctx, key, hello)
		} else {
			s, err = dialWS(ctx)
			if err != nil {
				wsFails++
			} else if err = s.send(ctx, hello); err != nil {
				s.close("")
			}
		}
		if err != nil {
			if usePoll {
				wsFails = 0 // try the WebSocket again next time
			}
			logf("can't reach Guard, retrying", "transport", map[bool]string{true: "long polling", false: "websocket"}[usePoll], "error", err.Error(), "inMs", backoff.Milliseconds())
			if !sleep(ctx, backoff) {
				break
			}
			backoff = min(backoff*2, time.Minute)
			continue
		}
		code, err := serve(ctx, s, w, &backoff)
		if !usePoll {
			wsFails = 0
		}
		w.sess.Store(nil)
		s.close("")
		if code != 0 {
			return code
		}
		var ce closedErr
		if errors.As(err, &ce) && (ce.code == 4001 || ce.code == 4003) {
			logf("stopping: Guard refused this node's credential", "code", ce.code, "reason", ce.reason)
			return 1
		}
		if ctx.Err() != nil {
			break
		}
		msg := ""
		if err != nil {
			msg = err.Error()
		}
		logf("disconnected, retrying", "error", msg, "inMs", backoff.Milliseconds())
		if !sleep(ctx, backoff) {
			break
		}
		backoff = min(backoff*2, time.Minute)
	}
	return 0
}

func sleep(ctx context.Context, d time.Duration) bool {
	select {
	case <-time.After(d):
		return true
	case <-ctx.Done():
		return false
	}
}

// serve handles one session: hello.ack, jobs, config, heartbeats, and a self-update when Guard advertises a newer build.
func serve(ctx context.Context, s session, w *worker, backoff *time.Duration) (int, error) {
	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var updateTo atomic.Value
	updated := make(chan int, 1)
	for {
		m, err := s.recv(sctx)
		if err != nil {
			select {
			case c := <-updated:
				return c, nil
			default:
			}
			return 0, err
		}
		if l, ok := m["limits"].(map[string]any); ok && (m["type"] == "hello.ack" || m["type"] == "config") {
			setLimits(l)
			w.pump()
		}
		switch m["type"] {
		case "hello.ack":
			if m["ok"] != true {
				logf("refused by Guard", "error", m["error"])
				continue
			}
			logf("connected", "url", cfg.Base, "transport", s.kind(), "node", m["nodeId"], "name", cfg.Name, "caps", caps, "limits", limits(), "version", version)
			*backoff = time.Second
			w.sess.Store(&s)
			go func() {
				t := time.NewTicker(25 * time.Second)
				defer t.Stop()
				for {
					if err := s.send(sctx, w.stats()); err != nil && sctx.Err() == nil {
						logf("heartbeat failed", "error", err.Error())
						s.close("heartbeat failed")
						cancel()
						return
					}
					select {
					case <-t.C:
					case <-sctx.Done():
						return
					}
				}
			}()
		case "job":
			b, _ := json.Marshal(m["job"])
			var j Job
			if json.Unmarshal(b, &j) == nil && j.ID != "" {
				w.add(j)
			}
		}
		if latest, ok := m["latest"].(map[string]any); ok && (m["type"] == "hello.ack" || m["type"] == "config") {
			v, _ := latest["version"].(string)
			if v != "" && newer(v, version) && cfg.AutoUpdate && updateTo.Swap(v) != v {
				go func() {
					for !w.idle() { // finish running jobs first; Guard can't hand new ones to a busy node faster than they finish
						if !sleep(sctx, 2*time.Second) {
							return
						}
					}
					if err := selfUpdate(sctx, v); err != nil {
						logf("self-update failed", "to", v, "error", err.Error())
						updateTo.Store("")
						return
					}
					logf("updated, restarting", "from", version, "to", v)
					updated <- 3
					s.close("updating")
					cancel()
				}()
			}
		}
	}
}

func goos() string { return runtime.GOOS }
