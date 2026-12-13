package main

// Native HTTP fetch through a chosen path (v2.3.5), for the security tests:
// the app itself is outside its own phone VPN, so to see what other apps
// get it asks through the same dialers the VPN uses.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/G0taW00dy/opnsense-cybervulcan/native/cvwg/tunnel"
	"github.com/G0taW00dy/opnsense-cybervulcan/native/cvwg/vpn"
)

type fetchReq struct {
	URL       string            `json:"url"`
	Method    string            `json:"method"`
	Headers   map[string]string `json:"headers"`
	Body      string            `json:"body"` // base64
	Via       string            `json:"via"`  // "proton" | "home" | "" (direct)
	DNS       string            `json:"dns"`  // DNS server reached through the same path
	TimeoutMs int               `json:"timeoutMs"`
}

type fetchResp struct {
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    string            `json:"body,omitempty"` // base64
	Error   string            `json:"error,omitempty"`
}

func fetchJSON(in string) string {
	out := func(r fetchResp) string { b, _ := json.Marshal(r); return string(b) }
	var r fetchReq
	if err := json.Unmarshal([]byte(in), &r); err != nil {
		return out(fetchResp{Error: "bad request"})
	}
	var d vpn.Dialer = directDialer
	switch r.Via {
	case "proton":
		d = protonDialer
	case "home":
		d = wireguardDialer
	}
	timeout := time.Duration(r.TimeoutMs) * time.Millisecond
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	var resolver *net.Resolver
	if r.Via != "" {
		dnsAP, err := parseAddrPort53(r.DNS)
		if err != nil {
			return out(fetchResp{Error: "DNS server needed for this path"})
		}
		resolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return d.DialContext(ctx, "udp", dnsAP.String())
		}}
	}
	dial := func(ctx context.Context, _, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		if ip, err := netip.ParseAddr(host); err == nil {
			return d.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), port))
		}
		if resolver == nil {
			return d.DialContext(ctx, "tcp", addr)
		}
		ips, err := resolver.LookupNetIP(ctx, "ip4", host)
		if err != nil {
			return nil, err
		}
		if len(ips) == 0 {
			return nil, errors.New("no IPv4 address for " + host)
		}
		return d.DialContext(ctx, "tcp", net.JoinHostPort(ips[0].Unmap().String(), port))
	}
	client := &http.Client{
		Timeout:   timeout,
		Transport: &http.Transport{DialContext: dial, ForceAttemptHTTP2: true, TLSHandshakeTimeout: timeout},
	}
	defer client.CloseIdleConnections()
	method := strings.ToUpper(strings.TrimSpace(r.Method))
	if method == "" {
		method = http.MethodGet
	}
	var body io.Reader
	if r.Body != "" {
		b, err := base64.StdEncoding.DecodeString(r.Body)
		if err != nil {
			return out(fetchResp{Error: "bad body"})
		}
		body = strings.NewReader(string(b))
	}
	req, err := http.NewRequest(method, r.URL, body)
	if err != nil {
		return out(fetchResp{Error: err.Error()})
	}
	for k, v := range r.Headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return out(fetchResp{Error: err.Error()})
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return out(fetchResp{Error: err.Error()})
	}
	h := map[string]string{}
	for k, v := range resp.Header {
		if len(v) > 0 {
			h[strings.ToLower(k)] = v[0]
		}
	}
	return out(fetchResp{Status: resp.StatusCode, Headers: h, Body: base64.StdEncoding.EncodeToString(data)})
}

// setOptionsJSON applies {"lowLag":bool} to the running tunnels and to new ones.
func setOptionsJSON(in string) string {
	var o struct {
		LowLag *bool `json:"lowLag"`
	}
	_ = json.Unmarshal([]byte(in), &o)
	ok := true
	if o.LowLag != nil {
		tunnel.LowLag.Store(*o.LowLag)
		mu.Lock()
		home, prot := current, proton
		mu.Unlock()
		for _, t := range []*tunnel.Tunnel{home, prot} {
			if t != nil && !t.SetLowLag(*o.LowLag) {
				ok = false
			}
		}
	}
	b, _ := json.Marshal(map[string]bool{"ok": ok})
	return string(b)
}
