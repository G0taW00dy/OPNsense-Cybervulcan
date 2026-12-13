package vpn

// Split routing and split DNS (v2.3).
//
// "Home devices only" and "Home + Proton" send only the home addresses
// through the home tunnel. Before v2.3 DNS was left with the phone's own
// network, and an IPv6-only mobile carrier (DNS64) answered the home names
// with a made-up IPv6 address that goes out over the carrier instead of the
// tunnel - the app then waited for it to time out ("Connection lost").
//
// With SplitDNS every lookup the system sends to the VPN's DNS server is
// answered here:
//
//   - home names (HomeSuffixes, e.g. "example.com" or "home.arpa") go to the
//     home DNS server through the home dialer, and their IPv6 (AAAA) and
//     HTTPS/SVCB lookups are answered "no records", so only the IPv4 address
//     that the tunnel carries is ever tried;
//   - every other name goes to the Upstream servers through UpstreamDialer
//     (the Proton tunnel in "Home + Proton", the normal network in "Home
//     devices only").
//
// With Options.Other set, destinations outside Allowed are not refused but
// dialled through Other (IPv4 only): the second tunnel of "Home + Proton".

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// SplitDNS configures the in-process DNS splitter. See the package notes above.
type SplitDNS struct {
	HomeSuffixes []string
	Home         netip.AddrPort // home DNS server (through the session's home dialer)
	Upstream     []netip.AddrPort
	// UpstreamDialer reaches Upstream. Nil = the normal network (net.Dialer).
	UpstreamDialer Dialer
	// Timeout per upstream attempt (default 4 s).
	Timeout time.Duration
	// TLSServerName (v2.3.1): when set, Upstream is DNS-over-TLS (port 853)
	// and the server certificate must be valid for this name, e.g.
	// "dns.quad9.net". The phone's network DNS then no longer replaces it.
	TLSServerName string

	dotMu   sync.Mutex
	dotIdle map[netip.AddrPort]*tls.Conn // one reusable connection per server
}

const (
	dnsTypeAAAA  = 28
	dnsTypeSVCB  = 64
	dnsTypeHTTPS = 65
)

// isHome reports whether name (any case, trailing dot allowed) is a home name.
func (sd *SplitDNS) isHome(name string) bool {
	n := strings.TrimSuffix(strings.ToLower(name), ".")
	for _, s := range sd.HomeSuffixes {
		s = strings.Trim(strings.ToLower(strings.TrimSpace(s)), ".")
		if s == "" {
			continue
		}
		if n == s || strings.HasSuffix(n, "."+s) {
			return true
		}
	}
	return false
}

// parseQuestion returns the first question's name and type and the offset
// just past the question section. ok is false for anything that is not a
// plain query with at least one question.
func parseQuestion(msg []byte) (name string, qtype uint16, end int, ok bool) {
	if len(msg) < 12 {
		return "", 0, 0, false
	}
	if msg[2]&0x80 != 0 { // QR set: a response, not a query
		return "", 0, 0, false
	}
	if binary.BigEndian.Uint16(msg[4:6]) == 0 {
		return "", 0, 0, false
	}
	i := 12
	var labels []string
	for {
		if i >= len(msg) {
			return "", 0, 0, false
		}
		l := int(msg[i])
		if l == 0 {
			i++
			break
		}
		if l&0xC0 != 0 || i+1+l > len(msg) { // no compression in a question
			return "", 0, 0, false
		}
		labels = append(labels, string(msg[i+1:i+1+l]))
		i += 1 + l
	}
	if i+4 > len(msg) {
		return "", 0, 0, false
	}
	qtype = binary.BigEndian.Uint16(msg[i : i+2])
	return strings.Join(labels, "."), qtype, i + 4, true
}

// emptyAnswer builds a "no records" (NOERROR, NODATA) reply to query, whose
// question ends at qend.
func emptyAnswer(query []byte, qend int) []byte {
	r := make([]byte, qend)
	copy(r, query[:qend])
	r[2] = 0x80 | (query[2] & 0x79) // QR, keep opcode and RD
	r[3] = 0x80                     // RA, RCODE 0
	binary.BigEndian.PutUint16(r[4:6], 1)
	binary.BigEndian.PutUint16(r[6:8], 0)
	binary.BigEndian.PutUint16(r[8:10], 0)
	binary.BigEndian.PutUint16(r[10:12], 0)
	return r
}

// errDNSClosed is returned by a closed splitDNSConn.
var errDNSClosed = errors.New("dns: closed")

// splitDNSConn is the "far side" of a DNS flow: every datagram the app
// writes is a query, answered (asynchronously) by Read.
type splitDNSConn struct {
	s    *Session
	sd   *SplitDNS
	ans  chan []byte
	done chan struct{}
	once sync.Once
}

func newSplitDNSConn(s *Session, sd *SplitDNS) *splitDNSConn {
	return &splitDNSConn{s: s, sd: sd, ans: make(chan []byte, 16), done: make(chan struct{})}
}

func (c *splitDNSConn) Write(b []byte) (int, error) {
	select {
	case <-c.done:
		return 0, errDNSClosed
	default:
	}
	q := append([]byte(nil), b...)
	go c.answer(q)
	return len(b), nil
}

func (c *splitDNSConn) answer(q []byte) {
	r := c.resolve(q)
	if r == nil {
		return // no answer: the app's resolver retries / times out
	}
	select {
	case c.ans <- r:
	case <-c.done:
	}
}

func (c *splitDNSConn) resolve(q []byte) []byte {
	name, qtype, qend, ok := parseQuestion(q)
	timeout := c.sd.Timeout
	if timeout <= 0 {
		timeout = 4 * time.Second
	}
	if ok && c.sd.isHome(name) {
		if qtype == dnsTypeAAAA || qtype == dnsTypeHTTPS || qtype == dnsTypeSVCB {
			return emptyAnswer(q, qend)
		}
		if c.sd.Home.IsValid() {
			if r := exchange(c.s.ctx, c.s.d, c.sd.Home, q, timeout); r != nil {
				return r
			}
			c.s.setErr(errors.New("home DNS did not answer through the tunnel"))
			return nil
		}
	}
	d := c.sd.UpstreamDialer
	if d == nil {
		d = &net.Dialer{}
	}
	for _, up := range c.s.upstreams(c.sd) {
		if c.sd.TLSServerName != "" {
			if r := c.sd.exchangeTLS(c.s.ctx, d, up, q, timeout); r != nil {
				return r
			}
			continue
		}
		if r := exchange(c.s.ctx, d, up, q, timeout); r != nil {
			return r
		}
	}
	return nil
}

// exchangeTLS sends one query over DNS-over-TLS (RFC 7858: 2-byte length
// prefix), reusing an idle connection to the server when there is one.
func (sd *SplitDNS) exchangeTLS(parent context.Context, d Dialer, server netip.AddrPort, q []byte, timeout time.Duration) []byte {
	try := func(conn *tls.Conn) []byte {
		_ = conn.SetDeadline(time.Now().Add(timeout))
		msg := make([]byte, 2+len(q))
		binary.BigEndian.PutUint16(msg, uint16(len(q)))
		copy(msg[2:], q)
		if _, err := conn.Write(msg); err != nil {
			return nil
		}
		for {
			var hdr [2]byte
			if _, err := io.ReadFull(conn, hdr[:]); err != nil {
				return nil
			}
			buf := make([]byte, binary.BigEndian.Uint16(hdr[:]))
			if _, err := io.ReadFull(conn, buf); err != nil {
				return nil
			}
			if len(buf) >= 2 && len(q) >= 2 && buf[0] == q[0] && buf[1] == q[1] {
				return buf
			}
		}
	}
	sd.dotMu.Lock()
	conn := sd.dotIdle[server]
	delete(sd.dotIdle, server)
	sd.dotMu.Unlock()
	if conn != nil {
		if r := try(conn); r != nil {
			sd.putIdle(server, conn)
			return r
		}
		_ = conn.Close()
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	raw, err := d.DialContext(ctx, "tcp", server.String())
	if err != nil {
		return nil
	}
	conn = tls.Client(raw, &tls.Config{ServerName: sd.TLSServerName, MinVersion: tls.VersionTLS12})
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil
	}
	r := try(conn)
	if r == nil {
		_ = conn.Close()
		return nil
	}
	sd.putIdle(server, conn)
	return r
}

func (sd *SplitDNS) putIdle(server netip.AddrPort, conn *tls.Conn) {
	sd.dotMu.Lock()
	defer sd.dotMu.Unlock()
	if sd.dotIdle == nil {
		sd.dotIdle = map[netip.AddrPort]*tls.Conn{}
	}
	if old := sd.dotIdle[server]; old != nil {
		_ = conn.Close() // keep one per server
		return
	}
	sd.dotIdle[server] = conn
}

// exchange sends one query over UDP and returns the reply (nil on failure).
func exchange(parent context.Context, d Dialer, server netip.AddrPort, q []byte, timeout time.Duration) []byte {
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	conn, err := d.DialContext(ctx, "udp", server.String())
	if err != nil {
		return nil
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(q); err != nil {
		return nil
	}
	buf := make([]byte, 4096)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return nil
		}
		if n >= 2 && len(q) >= 2 && buf[0] == q[0] && buf[1] == q[1] { // same ID
			return append([]byte(nil), buf[:n]...)
		}
	}
}

func (c *splitDNSConn) Read(b []byte) (int, error) {
	select {
	case r := <-c.ans:
		return copy(b, r), nil
	case <-c.done:
		return 0, errDNSClosed
	}
}

func (c *splitDNSConn) Close() error {
	c.once.Do(func() { close(c.done) })
	return nil
}

func (c *splitDNSConn) LocalAddr() net.Addr  { return &net.UDPAddr{} }
func (c *splitDNSConn) RemoteAddr() net.Addr { return &net.UDPAddr{} }

// Deadlines are not used by relay; reads end on Close.
func (c *splitDNSConn) SetDeadline(time.Time) error      { return nil }
func (c *splitDNSConn) SetReadDeadline(time.Time) error  { return nil }
func (c *splitDNSConn) SetWriteDeadline(time.Time) error { return nil }

var _ net.Conn = (*splitDNSConn)(nil)

// upstreams returns the current upstream servers (SetUpstreamDNS may change
// them on a network change).
func (s *Session) upstreams(sd *SplitDNS) []netip.AddrPort {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.upstream != nil {
		return s.upstream
	}
	return sd.Upstream
}

// SetUpstreamDNS replaces the split-DNS upstream servers (e.g. the phone's
// new network's DNS after a network change). Empty keeps the configured ones.
func (s *Session) SetUpstreamDNS(servers []netip.AddrPort) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(servers) == 0 {
		s.upstream = nil
		return
	}
	s.upstream = append([]netip.AddrPort(nil), servers...)
}

// SetUpstreamDNSIfDirect follows the phone's network DNS, but only when the
// upstream is the normal network (not a tunnel's own DNS).
func (s *Session) SetUpstreamDNSIfDirect(servers []netip.AddrPort) {
	if s.opts.Split == nil || s.opts.Split.UpstreamDialer != nil || s.opts.Split.TLSServerName != "" {
		return
	}
	s.SetUpstreamDNS(servers)
}

// dialerFor picks the dialer for dst: the home dialer for Allowed
// destinations, Other (IPv4 only) for the rest, nil = refused.
func (s *Session) dialerFor(dst netip.Addr) Dialer {
	if s.opts.allowed(dst) {
		return s.d
	}
	if s.opts.Other != nil && dst.Unmap().Is4() {
		return s.opts.Other
	}
	return nil
}
