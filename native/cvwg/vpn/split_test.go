package vpn

import (
	"context"
	"net"
	"net/netip"
	"testing"
)

func dnsQuery(name string, qtype uint16) []byte {
	b := []byte{0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1}
	start := 0
	for i := 0; i <= len(name); i++ {
		if i == len(name) || name[i] == '.' {
			b = append(b, byte(i-start))
			b = append(b, name[start:i]...)
			start = i + 1
		}
	}
	b = append(b, 0, byte(qtype>>8), byte(qtype), 0, 1)
	return append(b, 0, 0, 41, 16, 0, 0, 0, 0, 0, 0, 0) // EDNS OPT record
}

func TestSplitDNSHomeNames(t *testing.T) {
	sd := &SplitDNS{HomeSuffixes: []string{"example.com", "home.arpa."}}
	for n, want := range map[string]bool{
		"ha.example.com": true, "EXAMPLE.com.": true, "notexample.com": false,
		"x.home.arpa": true, "example.org": false,
	} {
		if sd.isHome(n) != want {
			t.Errorf("isHome(%q) = %v", n, !want)
		}
	}
}

func TestParseQuestionAndEmptyAnswer(t *testing.T) {
	q := dnsQuery("ha.example.com", dnsTypeAAAA)
	name, qt, end, ok := parseQuestion(q)
	if !ok || name != "ha.example.com" || qt != dnsTypeAAAA {
		t.Fatalf("parse = %q %d %v", name, qt, ok)
	}
	r := emptyAnswer(q, end)
	if len(r) != end || r[0] != 0x12 || r[1] != 0x34 || r[2] != 0x81 || r[3] != 0x80 || r[5] != 1 || r[7] != 0 || r[11] != 0 {
		t.Fatalf("answer = %x", r)
	}
	if _, _, _, ok := parseQuestion(r); ok {
		t.Fatal("a response must not parse as a query")
	}
	if _, _, _, ok := parseQuestion([]byte{1, 2, 3}); ok {
		t.Fatal("short message parsed")
	}
}

// A home name's AAAA lookup is answered locally (no records), its A lookup
// goes to the home DNS through the home dialer, other names upstream.
func TestSplitDNSConnRouting(t *testing.T) {
	var homeHits, upHits int
	echo := func(hits *int) Dialer {
		return DialerFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
			*hits++
			a, b := net.Pipe()
			go func() {
				buf := make([]byte, 512)
				n, err := b.Read(buf)
				if err != nil {
					return
				}
				buf[2] |= 0x80
				_, _ = b.Write(buf[:n])
				_ = b.Close()
			}()
			return a, nil
		})
	}
	s := &Session{ctx: context.Background(), d: echo(&homeHits)}
	sd := &SplitDNS{HomeSuffixes: []string{"example.com"}, Home: netip.MustParseAddrPort("10.0.0.1:53"),
		Upstream: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.53:53")}, UpstreamDialer: echo(&upHits)}
	s.opts.Split = sd
	c := newSplitDNSConn(s, sd)
	if r := c.resolve(dnsQuery("ha.example.com", dnsTypeAAAA)); r == nil || r[7] != 0 {
		t.Fatalf("AAAA for a home name: %x", r)
	}
	if homeHits != 0 || upHits != 0 {
		t.Fatal("AAAA for a home name must not leave the app")
	}
	if r := c.resolve(dnsQuery("ha.example.com", 1)); r == nil {
		t.Fatal("A for a home name: no answer")
	}
	if r := c.resolve(dnsQuery("www.example.org", 1)); r == nil {
		t.Fatal("other name: no answer")
	}
	if homeHits != 1 || upHits != 1 {
		t.Fatalf("home %d upstream %d, want 1 and 1", homeHits, upHits)
	}
	s.SetUpstreamDNSIfDirect([]netip.AddrPort{netip.MustParseAddrPort("198.51.100.1:53")})
	if got := s.upstreams(sd); got[0].String() != "192.0.2.53:53" {
		t.Fatalf("a tunnel upstream must not follow the phone's DNS: %v", got)
	}
}

func TestDialerFor(t *testing.T) {
	home := DialerFunc(func(context.Context, string, string) (net.Conn, error) { return nil, nil })
	s := &Session{opts: Options{Allowed: []netip.Prefix{netip.MustParsePrefix("10.10.0.0/16")}}, d: home}
	if s.dialerFor(netip.MustParseAddr("10.10.10.5")) == nil || s.dialerFor(netip.MustParseAddr("1.1.1.1")) != nil {
		t.Fatal("without Other only home addresses may be dialled")
	}
	s.opts.Other = home
	if s.dialerFor(netip.MustParseAddr("1.1.1.1")) == nil {
		t.Fatal("with Other the rest goes through it")
	}
	if s.dialerFor(netip.MustParseAddr("2001:db8::1")) != nil {
		t.Fatal("IPv6 outside home must stay blocked")
	}
}
