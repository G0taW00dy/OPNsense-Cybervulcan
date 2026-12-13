// Package tunnel runs a WireGuard client entirely in user space (wireguard-go
// on a gVisor netstack). No TUN device, no VpnService and no admin rights are
// needed: the tunnel is only visible to this app.
//
// The app reaches the router through a loopback TCP forwarder (package
// forward, shared with the Tailscale engine):
//
//	app --TCP--> 127.0.0.1:<random port> --netstack/WireGuard--> target (router:443)
//
// Every forwarded connection must start with the 32-byte access token from
// the Config, so other apps or processes on the same device cannot use the
// forwarder.
package tunnel

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/G0taW00dy/opnsense-cybervulcan/native/cvwg/forward"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// TokenSize is the length of the access token each forwarded connection
// must send first.
const TokenSize = forward.TokenSize

// Config describes one WireGuard peer (the home router) and the single TCP
// target that the forwarder may reach through it.
type Config struct {
	// Base64 WireGuard keys (as in wg-quick files).
	PrivateKey    string `json:"privateKey"`
	PeerPublicKey string `json:"peerPublicKey"`
	PresharedKey  string `json:"presharedKey,omitempty"`

	// Endpoint is "ip:port". The app resolves host names itself so DNS goes
	// through the platform resolver.
	Endpoint string `json:"endpoint"`

	// Address is this app's tunnel address, e.g. "10.10.99.2" or "10.10.99.2/32".
	Address string `json:"address"`

	// AllowedIPs routed into the tunnel, e.g. ["10.10.10.254/32"].
	AllowedIPs []string `json:"allowedIPs"`

	// PersistentKeepalive in seconds (0 = off).
	PersistentKeepalive int `json:"keepalive"`

	// Target is the only destination the forwarder dials, e.g. "10.10.10.254:443".
	// Empty (with an empty Token) = no loopback forwarder: the tunnel is only
	// used through DialContext (v2.3: the Proton tunnel of "Home + Proton").
	Target string `json:"target"`

	// Token is the base64 access token (TokenSize bytes).
	Token string `json:"token"`

	// MTU of the virtual interface (default 1280, safe behind other VPNs).
	MTU int `json:"mtu,omitempty"`
}

// Status is a snapshot of the running tunnel.
type Status struct {
	Up            bool   `json:"up"`
	Port          int    `json:"port"`
	LastHandshake int64  `json:"lastHandshake"` // unix seconds, 0 = never
	RxBytes       int64  `json:"rx"`
	TxBytes       int64  `json:"tx"`
	LastError     string `json:"lastError,omitempty"`
	// Rebinds counts watchdog / network-change socket rebinds (v2.3).
	Rebinds int64 `json:"rebinds"`
}

// Tunnel is one running user-space WireGuard client plus its forwarder.
type Tunnel struct {
	dev    *device.Device
	tnet   *netstack.Net
	fwd    *forward.Forwarder
	target netip.AddrPort
	// allowed are the AllowedIPs: the only destinations DialContext reaches.
	allowed []netip.Prefix

	mu      sync.Mutex
	lastErr string
	closed  bool
	rebinds int64
	stop    chan struct{}
}

func keyHex(name, b64 string, optional bool) (string, error) {
	b64 = strings.TrimSpace(b64)
	if b64 == "" {
		if optional {
			return "", nil
		}
		return "", fmt.Errorf("%s is missing", name)
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(raw) != 32 {
		return "", fmt.Errorf("%s is not a WireGuard key (32 bytes, base64)", name)
	}
	return hex.EncodeToString(raw), nil
}

func parseAddr(s string) (netip.Addr, error) {
	s = strings.TrimSpace(s)
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Addr(), nil
	}
	return netip.ParseAddr(s)
}

// parseAllowed parses AllowedIPs ("a.b.c.d/nn" or a bare address).
func parseAllowed(list []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, a := range list {
		a = strings.TrimSpace(a)
		p, err := netip.ParsePrefix(a)
		if err != nil {
			addr, err2 := netip.ParseAddr(a)
			if err2 != nil {
				return nil, fmt.Errorf("allowed IP %q is not an address or CIDR", a)
			}
			p = netip.PrefixFrom(addr, addr.BitLen())
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

// uapiConfig builds the wireguard-go IPC configuration for c.
func uapiConfig(c *Config) (string, error) {
	priv, err := keyHex("private key", c.PrivateKey, false)
	if err != nil {
		return "", err
	}
	pub, err := keyHex("router public key", c.PeerPublicKey, false)
	if err != nil {
		return "", err
	}
	psk, err := keyHex("pre-shared key", c.PresharedKey, true)
	if err != nil {
		return "", err
	}
	ep, err := netip.ParseAddrPort(strings.TrimSpace(c.Endpoint))
	if err != nil {
		return "", fmt.Errorf("endpoint %q must be ip:port", c.Endpoint)
	}
	if len(c.AllowedIPs) == 0 {
		return "", errors.New("allowed IPs are missing")
	}
	if c.PersistentKeepalive < 0 || c.PersistentKeepalive > 65535 {
		return "", errors.New("keepalive out of range")
	}
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\n", priv)
	b.WriteString("replace_peers=true\n")
	fmt.Fprintf(&b, "public_key=%s\n", pub)
	if psk != "" {
		fmt.Fprintf(&b, "preshared_key=%s\n", psk)
	}
	fmt.Fprintf(&b, "endpoint=%s\n", ep.String())
	fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", c.PersistentKeepalive)
	b.WriteString("replace_allowed_ips=true\n")
	allowed, err := parseAllowed(c.AllowedIPs)
	if err != nil {
		return "", err
	}
	for _, p := range allowed {
		fmt.Fprintf(&b, "allowed_ip=%s\n", p.String())
	}
	return b.String(), nil
}

// Start brings the tunnel up and starts the loopback forwarder. It does not
// wait for a handshake: the first forwarded connection triggers it.
func Start(c Config) (*Tunnel, error) {
	uapi, err := uapiConfig(&c)
	if err != nil {
		return nil, err
	}
	local, err := parseAddr(c.Address)
	if err != nil {
		return nil, fmt.Errorf("tunnel address %q is not valid", c.Address)
	}
	var target netip.AddrPort
	noForwarder := strings.TrimSpace(c.Target) == "" && strings.TrimSpace(c.Token) == ""
	var token []byte
	if !noForwarder {
		target, err = netip.ParseAddrPort(strings.TrimSpace(c.Target))
		if err != nil {
			return nil, fmt.Errorf("target %q must be ip:port", c.Target)
		}
		token, err = forward.ParseToken(c.Token)
		if err != nil {
			return nil, err
		}
	}
	mtu := c.MTU
	if mtu <= 0 {
		mtu = 1280
	}

	allowed, err := parseAllowed(c.AllowedIPs)
	if err != nil {
		return nil, err
	}
	t := &Tunnel{target: target, allowed: allowed, stop: make(chan struct{})}
	logger := &device.Logger{
		Verbosef: device.DiscardLogf,
		Errorf: func(format string, args ...any) {
			t.mu.Lock()
			t.lastErr = fmt.Sprintf(format, args...)
			t.mu.Unlock()
		},
	}

	tdev, tnet, err := netstack.CreateNetTUN([]netip.Addr{local}, nil, mtu)
	if err != nil {
		return nil, fmt.Errorf("netstack: %w", err)
	}
	dev := device.NewDevice(tdev, conn.NewDefaultBind(), logger)
	if err := dev.IpcSet(uapi); err != nil {
		dev.Close()
		return nil, fmt.Errorf("wireguard config: %w", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, fmt.Errorf("wireguard up: %w", err)
	}
	t.dev, t.tnet = dev, tnet
	if LowLag.Load() {
		applyLowLag(tnet, true)
	}
	if !noForwarder {
		fwd, err := forward.Start(token, t.dial, t.setErr)
		if err != nil {
			dev.Close()
			return nil, fmt.Errorf("loopback listener: %w", err)
		}
		t.fwd = fwd
	}
	go t.watchdog()
	return t, nil
}

// Port is the loopback port of the forwarder (0 without one).
func (t *Tunnel) Port() int {
	if t.fwd == nil {
		return 0
	}
	return t.fwd.Port()
}

// Watchdog tuning (v2.3). WireGuard re-handshakes every 2 minutes while
// packets flow, so a session that is sending but has no handshake for
// staleAfter is stuck - typically the UDP socket still sits on a network the
// phone has left (mobile tower / Wi-Fi change, IPv6-only carrier NAT64
// re-mapping). BindUpdate re-opens the sockets on the current network.
var (
	watchEvery = 10 * time.Second
	staleAfter = 150 * time.Second
	firstAfter = 20 * time.Second
	timeNow    = time.Now
)

// Rebind re-opens the tunnel's UDP sockets on the current network (call it
// on a network change). Safe to call any time.
func (t *Tunnel) Rebind() {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return
	}
	t.rebinds++
	t.mu.Unlock()
	if err := t.dev.BindUpdate(); err != nil {
		t.setErr(fmt.Errorf("rebind: %w", err))
	}
}

// needsRebind decides from two samples whether the tunnel is stuck: it sent
// something since the last check but has not had a handshake for too long.
func needsRebind(started, now time.Time, lastHandshake int64, txBefore, txNow int64) bool {
	if txNow <= txBefore {
		return false // nothing to send: an idle tunnel is fine
	}
	if lastHandshake == 0 {
		return now.Sub(started) >= firstAfter
	}
	return now.Sub(time.Unix(lastHandshake, 0)) >= staleAfter
}

func (t *Tunnel) watchdog() {
	started := timeNow()
	var lastTx int64 = -1
	var lastRebind time.Time
	tk := time.NewTicker(watchEvery)
	defer tk.Stop()
	for {
		select {
		case <-t.stop:
			return
		case <-tk.C:
		}
		st := t.Status()
		now := timeNow()
		if lastTx >= 0 && now.Sub(lastRebind) >= staleAfter/2 &&
			needsRebind(started, now, st.LastHandshake, lastTx, st.TxBytes) {
			lastRebind = now
			t.Rebind()
		}
		lastTx = st.TxBytes
	}
}

func (t *Tunnel) dial(ctx context.Context) (net.Conn, error) {
	rc, err := t.tnet.DialContextTCPAddrPort(ctx, t.target)
	if err != nil {
		return nil, fmt.Errorf("dial %s through tunnel: %w", t.target, err)
	}
	return rc, nil
}

func (t *Tunnel) setErr(err error) {
	t.mu.Lock()
	t.lastErr = err.Error()
	t.mu.Unlock()
}

// ErrNotAllowed is returned by DialContext for a destination outside the
// tunnel's AllowedIPs (WireGuard would silently drop its packets).
var ErrNotAllowed = errors.New("destination is outside the tunnel's allowed IPs")

// DialContext opens a TCP or UDP connection through the tunnel to address
// ("ip:port", no host names). It makes the tunnel usable as a vpn.Dialer for
// the system-VPN modes ("home devices", "everything"); the loopback
// forwarder is not involved and keeps working as before. The destination
// must be inside AllowedIPs, so the app config must list the home devices
// (or 0.0.0.0/0 for "everything") there; the app adds them itself (lib/src/core/remote_modes.dart
// tunnelAllowedIps, docs/ADMIN-SETUP.md "Remote modes").
func (t *Tunnel) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	t.mu.Lock()
	closed := t.closed
	t.mu.Unlock()
	if closed {
		return nil, net.ErrClosed
	}
	switch network {
	case "tcp", "tcp4", "tcp6", "udp", "udp4", "udp6":
	default:
		return nil, fmt.Errorf("network %q is not supported through the tunnel", network)
	}
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return nil, fmt.Errorf("address %q must be ip:port", address)
	}
	if !t.allows(ap.Addr()) {
		return nil, ErrNotAllowed
	}
	if network[:3] == "udp" {
		return t.tnet.DialUDPAddrPort(netip.AddrPort{}, ap)
	}
	return t.tnet.DialContextTCPAddrPort(ctx, ap)
}

func (t *Tunnel) allows(a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range t.allowed {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// Status reads handshake time and byte counters from wireguard-go.
func (t *Tunnel) Status() Status {
	s := Status{Up: true, Port: t.Port()}
	if cfg, err := t.dev.IpcGet(); err == nil {
		sc := bufio.NewScanner(strings.NewReader(cfg))
		for sc.Scan() {
			k, v, ok := strings.Cut(sc.Text(), "=")
			if !ok {
				continue
			}
			n, _ := strconv.ParseInt(v, 10, 64)
			switch k {
			case "last_handshake_time_sec":
				s.LastHandshake = n
			case "rx_bytes":
				s.RxBytes = n
			case "tx_bytes":
				s.TxBytes = n
			}
		}
	}
	t.mu.Lock()
	s.LastError = t.lastErr
	s.Rebinds = t.rebinds
	t.mu.Unlock()
	return s
}

// Close stops the forwarder and the WireGuard device.
func (t *Tunnel) Close() {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return
	}
	t.closed = true
	t.mu.Unlock()
	close(t.stop)
	if t.fwd != nil {
		t.fwd.Close()
	}
	t.dev.Close()
}
