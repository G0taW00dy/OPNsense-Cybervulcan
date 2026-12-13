package tunnel

// "Keep lag low" (v2.3.5): smaller TCP buffers inside the tunnel's netstack.
//
// Through the phone's own tunnels a busy download or upload filled the
// mobile network's queues (922 ms loaded ping through Proton vs ~110 ms
// on the bare line, 12-13 Dec). The netstack's default TCP buffers (1 MiB,
// growing to 4 MiB) let each connection keep that much data in flight.
// Capping them keeps the queue short at the cost of peak speed on a long,
// fast path; it only affects connections opened after the change.

import (
	"reflect"
	"sync/atomic"
	"unsafe"

	"golang.zx2c4.com/wireguard/tun/netstack"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

// LowLag is applied to every tunnel created after it is set (and by
// SetLowLag to running ones).
var LowLag atomic.Bool

// netStack returns the gVisor stack inside wireguard's netstack.Net (an
// unexported field of the pinned wireguard version); nil if it changed.
func netStack(n *netstack.Net) *stack.Stack {
	if n == nil {
		return nil
	}
	f := reflect.ValueOf(n).Elem().FieldByName("stack")
	if !f.IsValid() || f.Type() != reflect.TypeOf((*stack.Stack)(nil)) {
		return nil
	}
	return *(**stack.Stack)(unsafe.Pointer(f.UnsafeAddr()))
}

// bufferSizes returns the TCP receive and send buffer ranges for on/off.
func bufferSizes(on bool) (tcpip.TCPReceiveBufferSizeRangeOption, tcpip.TCPSendBufferSizeRangeOption) {
	if on {
		return tcpip.TCPReceiveBufferSizeRangeOption{Min: 4 << 10, Default: 128 << 10, Max: 512 << 10},
			tcpip.TCPSendBufferSizeRangeOption{Min: 4 << 10, Default: 64 << 10, Max: 256 << 10}
	}
	return tcpip.TCPReceiveBufferSizeRangeOption{Min: 4 << 10, Default: 1 << 20, Max: 4 << 20},
		tcpip.TCPSendBufferSizeRangeOption{Min: 4 << 10, Default: 1 << 20, Max: 4 << 20}
}

// applyLowLag sets the buffer sizes on the tunnel's stack. False = the
// stack could not be reached (wireguard changed its internals).
func applyLowLag(n *netstack.Net, on bool) bool {
	st := netStack(n)
	if st == nil {
		return false
	}
	rcv, snd := bufferSizes(on)
	_ = st.SetTransportProtocolOption(tcp.ProtocolNumber, &rcv)
	_ = st.SetTransportProtocolOption(tcp.ProtocolNumber, &snd)
	mod := tcpip.TCPModerateReceiveBufferOption(true)
	_ = st.SetTransportProtocolOption(tcp.ProtocolNumber, &mod)
	return true
}

// SetLowLag applies "Keep lag low" to this running tunnel.
func (t *Tunnel) SetLowLag(on bool) bool {
	t.mu.Lock()
	n := t.tnet
	t.mu.Unlock()
	return applyLowLag(n, on)
}
