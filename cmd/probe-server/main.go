package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/hazemkya/cryptodoom/probe"
)

type problemDetail struct {
	Type   string `json:"type"`
	Title  string `json:"title"`
	Status int    `json:"status"`
	Detail string `json:"detail"`
}

func writeProblem(w http.ResponseWriter, status int, slug, title, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(problemDetail{
		Type:   "https://cryptodoom.hazem.sa/problems/" + slug,
		Title:  title,
		Status: status,
		Detail: detail,
	})
}

// Cap concurrent probes per 256 MiB lite container to prevent socket/memory exhaustion.
const maxConcurrentProbes = 5

var probeSem = make(chan struct{}, maxConcurrentProbes)

func handleProbe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeProblem(w, http.StatusMethodNotAllowed, "method-not-allowed", "Method Not Allowed", "Use POST /probe with a JSON body.")
		return
	}

	select {
	case probeSem <- struct{}{}:
		defer func() { <-probeSem }()
	default:
		w.Header().Set("Retry-After", "5")
		writeProblem(w, http.StatusServiceUnavailable, "probe-busy", "Probe Engine Busy", "Probe container concurrency limit reached. Retry in a few seconds.")
		return
	}

	defer r.Body.Close()
	body, err := io.ReadAll(io.LimitReader(r.Body, 8*1024))
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid-body", "Invalid Request Body", err.Error())
		return
	}

	var req probe.Request
	if err := json.Unmarshal(body, &req); err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid-json", "Invalid JSON", err.Error())
		return
	}

	// Hard safety invariant: hosted probe server NEVER allows private/loopback/internal targets.
	req.AllowPrivate = false
	req.Timeout = 15 * time.Second
	if req.Mode != "ssh" {
		req.Port = 443
	}

	ctx, cancel := context.WithTimeout(r.Context(), 16*time.Second)
	defer cancel()

	var report *probe.Report
	if req.Mode == "ssh" {
		report, err = probe.CheckSSH(ctx, req)
	} else {
		report, err = probe.Check(ctx, req)
	}
	if err != nil {
		switch {
		case errors.Is(err, probe.ErrInvalidHost):
			writeProblem(w, http.StatusBadRequest, "invalid-host", "Invalid Hostname", err.Error())
		case errors.Is(err, probe.ErrBlockedTarget):
			writeProblem(w, http.StatusUnprocessableEntity, "blocked-target", "Blocked Target", err.Error())
		default:
			writeProblem(w, http.StatusBadGateway, "probe-failed", "Probe Failed", err.Error())
		}
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(report)
}

func handleHealth(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"status":"ok","engine":"cryptodoom-go1.27"}`))
}

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", handleHealth)
	mux.HandleFunc("/probe", handleProbe)

	srv := &http.Server{
		Addr:              ":" + port,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      25 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	log.Printf("cryptodoom probe-server listening on :%s", port)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("server error: %v", err)
	}
}
