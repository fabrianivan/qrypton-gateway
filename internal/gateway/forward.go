package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"

	"github.com/fabrianivan/qrypton-gateway/internal/config"
	"github.com/fabrianivan/qrypton-gateway/wire"
)

type route struct {
	prefix   string
	upstream *url.URL
	strip    bool
	methods  map[string]bool // nil allows every supported method
	clients  map[string]bool // nil allows every registered client
}

func newRoute(rc *config.Route) *route {
	rt := &route{prefix: rc.Prefix, upstream: rc.UpstreamURL, strip: rc.StripPrefix}
	if len(rc.Methods) > 0 {
		rt.methods = make(map[string]bool, len(rc.Methods))
		for _, m := range rc.Methods {
			rt.methods[m] = true
		}
	}
	if len(rc.Clients) > 0 {
		rt.clients = make(map[string]bool, len(rc.Clients))
		for _, id := range rc.Clients {
			rt.clients[id] = true
		}
	}
	return rt
}

// matches compares whole path segments, so "/api/echo" does not match "/api/echoes".
func (rt *route) matches(p string) bool {
	if rt.prefix == "/" {
		return true
	}
	return p == rt.prefix || strings.HasPrefix(p, rt.prefix+"/")
}

func (g *Gateway) match(p string) *route {
	for _, rt := range g.routes {
		if rt.matches(p) {
			return rt
		}
	}
	return nil
}

// process turns an authenticated plaintext into the response to seal for the client.
// It always returns a response: once a client has proven who it is, every outcome is
// reported inside the protected channel. closeSession is set when a session asked to
// be closed.
func (g *Gateway) process(ctx context.Context, c *caller, mode string, plaintext []byte) (resp *wire.Response, in *wire.Request, closeSession bool) {
	in = new(wire.Request)
	if err := json.Unmarshal(plaintext, in); err != nil {
		return gatewayError("", http.StatusBadRequest, "bad_request", "the request record is not valid JSON"), in, false
	}
	if err := in.Validate(); err != nil {
		id := in.ID
		if !wire.ValidRequestID(id) {
			id = ""
		}
		return gatewayError(id, http.StatusBadRequest, "bad_request", err.Error()), in, false
	}
	if in.Op == wire.OpClose {
		if mode != modeSession {
			return gatewayError(in.ID, http.StatusBadRequest, "bad_request", "only a session can be closed"), in, false
		}
		return &wire.Response{V: wire.Version, ID: in.ID, Status: http.StatusNoContent, Source: wire.SourceGateway}, in, true
	}
	if !c.limiter.allow(c.id, g.now()) {
		return gatewayError(in.ID, http.StatusTooManyRequests, "rate_limited", "the client's request rate limit is exhausted"), in, false
	}
	if int64(len(in.Body)) > g.cfg.MaxBodyBytes {
		return gatewayError(in.ID, http.StatusRequestEntityTooLarge, "body_too_large", "the request body exceeds max_body_bytes"), in, false
	}
	return g.forward(ctx, c, mode, in), in, false
}

// forward routes one request to its upstream and collects the answer.
func (g *Gateway) forward(ctx context.Context, c *caller, mode string, in *wire.Request) *wire.Response {
	u, err := url.ParseRequestURI(in.Path)
	if err != nil || u.Scheme != "" || u.Host != "" || !cleanPath(u) {
		return gatewayError(in.ID, http.StatusBadRequest, "bad_path", "the path must be absolute and normalised")
	}
	rt := g.match(u.Path)
	if rt == nil {
		return gatewayError(in.ID, http.StatusNotFound, "no_route", "no route matches the path")
	}
	if rt.clients != nil && !rt.clients[c.id] {
		return gatewayError(in.ID, http.StatusForbidden, "forbidden", "the client may not use this route")
	}
	if rt.methods != nil && !rt.methods[in.Method] {
		return gatewayError(in.ID, http.StatusMethodNotAllowed, "method_not_allowed", "the route does not allow this method")
	}

	forwarded := u.Path
	if rt.strip && rt.prefix != "/" {
		forwarded = strings.TrimPrefix(forwarded, rt.prefix)
		if forwarded == "" {
			forwarded = "/"
		}
	}
	// The target is built from the configured upstream; the client only ever
	// contributes a normalised path and a query.
	target := *rt.upstream
	target.Path = strings.TrimSuffix(rt.upstream.Path, "/") + forwarded
	target.RawPath = ""
	target.RawQuery = u.RawQuery

	ctx, cancel := context.WithTimeout(ctx, g.cfg.UpstreamTimeout())
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, in.Method, target.String(), bytes.NewReader(in.Body))
	if err != nil {
		return gatewayError(in.ID, http.StatusBadRequest, "bad_request", "the request cannot be forwarded")
	}
	if len(in.Header) > maxHeaderFields {
		return gatewayError(in.ID, http.StatusBadRequest, "bad_header", "too many header fields")
	}
	for name, values := range in.Header {
		if !validHeaderName(name) {
			return gatewayError(in.ID, http.StatusBadRequest, "bad_header", "invalid header field name")
		}
		canonical := http.CanonicalHeaderKey(name)
		if skipRequestHeader(canonical) {
			continue
		}
		for _, v := range values {
			if !validHeaderValue(v) {
				return gatewayError(in.ID, http.StatusBadRequest, "bad_header", "invalid header field value")
			}
			req.Header.Add(canonical, v)
		}
	}
	// What the upstream may trust: the gateway authenticated this client.
	req.Header.Set("X-Qgw-Client", c.id)
	req.Header.Set("X-Qgw-Mode", mode)
	req.Header.Set("X-Qgw-Request-Id", in.ID)

	res, err := g.upstream.Do(req)
	if err != nil {
		return upstreamFailure(in.ID, err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, g.cfg.MaxBodyBytes+1))
	if err != nil {
		return upstreamFailure(in.ID, err)
	}
	if int64(len(body)) > g.cfg.MaxBodyBytes {
		return gatewayError(in.ID, http.StatusBadGateway, "upstream_response_too_large", "the upstream response exceeds max_body_bytes")
	}

	header := make(map[string][]string, len(res.Header))
	for name, values := range res.Header {
		if hopByHop[name] || name == "Content-Length" {
			continue
		}
		header[name] = values
	}
	return &wire.Response{
		V:      wire.Version,
		ID:     in.ID,
		Status: res.StatusCode,
		Source: wire.SourceUpstream,
		Header: header,
		Body:   body,
	}
}

func upstreamFailure(id string, err error) *wire.Response {
	if errors.Is(err, context.DeadlineExceeded) {
		return gatewayError(id, http.StatusGatewayTimeout, "upstream_timeout", "the upstream did not answer in time")
	}
	return gatewayError(id, http.StatusBadGateway, "upstream_unreachable", "the upstream could not be reached")
}

// gatewayError is a response produced by the gateway itself rather than an upstream.
func gatewayError(id string, status int, code, message string) *wire.Response {
	body, _ := json.Marshal(map[string]string{"error": code, "message": message})
	return &wire.Response{
		V:      wire.Version,
		ID:     id,
		Status: status,
		Source: wire.SourceGateway,
		Error:  code,
		Header: map[string][]string{"Content-Type": {"application/json"}},
		Body:   body,
	}
}

// cleanPath accepts only paths that mean the same thing to the gateway and to any
// upstream: no dot segments, no doubled slashes, no encoded separators and no control
// characters. Route access rules are decided on the path, so it must not be possible
// to spell a path that the gateway and the upstream read differently.
func cleanPath(u *url.URL) bool {
	escaped := strings.ToLower(u.EscapedPath())
	if strings.Contains(escaped, "%2f") || strings.Contains(escaped, "%5c") || strings.Contains(u.Path, `\`) {
		return false
	}
	for i := 0; i < len(u.Path); i++ {
		if u.Path[i] < 0x20 || u.Path[i] == 0x7f {
			return false
		}
	}
	cleaned := path.Clean(u.Path)
	return u.Path == cleaned || u.Path == cleaned+"/"
}

const maxHeaderFields = 100

var hopByHop = map[string]bool{
	"Connection":          true,
	"Keep-Alive":          true,
	"Proxy-Authenticate":  true,
	"Proxy-Authorization": true,
	"Proxy-Connection":    true,
	"Te":                  true,
	"Trailer":             true,
	"Transfer-Encoding":   true,
	"Upgrade":             true,
}

// skipRequestHeader drops header fields a client must not control: hop-by-hop fields,
// the ones the gateway computes, and the identity fields it vouches for.
func skipRequestHeader(canonical string) bool {
	return hopByHop[canonical] ||
		canonical == "Host" ||
		canonical == "Content-Length" ||
		canonical == "Forwarded" ||
		strings.HasPrefix(canonical, "X-Qgw-") ||
		strings.HasPrefix(canonical, "X-Forwarded-")
}

func validHeaderName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0:
		default:
			return false
		}
	}
	return true
}

func validHeaderValue(value string) bool {
	for i := 0; i < len(value); i++ {
		c := value[i]
		if (c < 0x20 && c != '\t') || c == 0x7f {
			return false
		}
	}
	return true
}
