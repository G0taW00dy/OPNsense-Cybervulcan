package tunnel

import (
	"net/netip"
	"testing"

	"golang.zx2c4.com/wireguard/tun/netstack"
)

// The low-lag tuning reaches into wireguard's netstack: fail loudly here if
// a wireguard update moves that field.
func TestLowLagReachesStack(t *testing.T) {
	dev, n, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.0.0.2")}, nil, 1280)
	if err != nil {
		t.Fatal(err)
	}
	defer dev.Close()
	if netStack(n) == nil {
		t.Fatal("netstack internals changed: stack field not found")
	}
	if !applyLowLag(n, true) || !applyLowLag(n, false) {
		t.Fatal("could not apply buffer sizes")
	}
}
