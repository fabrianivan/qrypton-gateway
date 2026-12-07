// Package echo is a small upstream service for trying the gateway out. It reports
// exactly what reached it, which makes it easy to see what the gateway forwarded.
package echo

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"time"
	"unicode/utf8"
)

// Report is what the echo handler answers with.
type Report struct {
	Upstream string              `json:"upstream"`
	Method   string              `json:"method"`
	Path     string              `json:"path"`
	Query    string              `json:"query,omitempty"`
	Header   map[string][]string `json:"header"`
	Body     string              `json:"body,omitempty"`
	BodyLen  int                 `json:"body_len"`
}

const maxBody = 64 << 20

// Handler returns the upstream. Besides echoing any request it offers:
//
//	/status/{code}   answer with the given status code
//	/slow?ms=N       wait N milliseconds, then echo
//	/bytes/{n}       answer with n bytes
//	/redirect        answer 302 to /redirected
func Handler(name string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/status/{code}", func(w http.ResponseWriter, r *http.Request) {
		code, err := strconv.Atoi(r.PathValue("code"))
		if err != nil || code < 200 || code > 599 {
			http.Error(w, "status code must be between 200 and 599", http.StatusBadRequest)
			return
		}
		writeReport(w, r, name, code)
	})
	mux.HandleFunc("/slow", func(w http.ResponseWriter, r *http.Request) {
		ms, _ := strconv.Atoi(r.URL.Query().Get("ms"))
		if ms < 0 || ms > 60_000 {
			http.Error(w, "ms must be between 0 and 60000", http.StatusBadRequest)
			return
		}
		select {
		case <-time.After(time.Duration(ms) * time.Millisecond):
		case <-r.Context().Done():
			return
		}
		writeReport(w, r, name, http.StatusOK)
	})
	mux.HandleFunc("/bytes/{n}", func(w http.ResponseWriter, r *http.Request) {
		n, err := strconv.Atoi(r.PathValue("n"))
		if err != nil || n < 0 || n > maxBody {
			http.Error(w, "n must be between 0 and 67108864", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(bytes.Repeat([]byte{'x'}, n))
	})
	mux.HandleFunc("/redirect", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/redirected", http.StatusFound)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeReport(w, r, name, http.StatusOK)
	})
	return mux
}

func writeReport(w http.ResponseWriter, r *http.Request, name string, status int) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, maxBody))
	report := Report{
		Upstream: name,
		Method:   r.Method,
		Path:     r.URL.Path,
		Query:    r.URL.RawQuery,
		Header:   r.Header,
		BodyLen:  len(body),
	}
	if utf8.Valid(body) {
		report.Body = string(body)
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Echo-Upstream", name)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(report)
}
