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
	"net/netip"
	"reflect"
	"sync/atomic"
	"time"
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

// Adaptive "Keep lag low" (v2.3.6): ping a fixed address through the tunnel
// every 2 s; when the ping rises well above its recent best (a queue is
// building somewhere on the path) the buffers go tighter still, and once it
// has been calm for 10 s they go back to the normal low-lag sizes.
const (
	adaptEvery   = 2 * time.Second
	adaptWindow  = 30 // samples (1 min) for the "recent best"
	adaptTighten = 80 * time.Millisecond
	adaptCalm    = 30 * time.Millisecond
	adaptCalmFor = 5 // samples
)

func tightSizes() (tcpip.TCPReceiveBufferSizeRangeOption, tcpip.TCPSendBufferSizeRangeOption) {
	return tcpip.TCPReceiveBufferSizeRangeOption{Min: 4 << 10, Default: 64 << 10, Max: 192 << 10},
		tcpip.TCPSendBufferSizeRangeOption{Min: 4 << 10, Default: 32 << 10, Max: 96 << 10}
}

func setSizes(n *netstack.Net, rcv tcpip.TCPReceiveBufferSizeRangeOption, snd tcpip.TCPSendBufferSizeRangeOption) {
	if st := netStack(n); st != nil {
		_ = st.SetTransportProtocolOption(tcp.ProtocolNumber, &rcv)
		_ = st.SetTransportProtocolOption(tcp.ProtocolNumber, &snd)
	}
}

// pingOnce sends one ICMP echo through the tunnel and waits for the reply.
func pingOnce(n *netstack.Net, target netip.Addr, seq uint16, timeout time.Duration) (time.Duration, bool) {
	c, err := n.DialPingAddr(netip.Addr{}, target)
	if err != nil {
		return 0, false
	}
	defer c.Close()
	msg := []byte{8, 0, 0, 0, 0x43, 0x56, byte(seq >> 8), byte(seq), 'c', 'v', 'l', 'g'}
	sum := icmpChecksum(msg)
	msg[2], msg[3] = byte(sum>>8), byte(sum)
	_ = c.SetDeadline(time.Now().Add(timeout))
	start := time.Now()
	if _, err := c.Write(msg); err != nil {
		return 0, false
	}
	buf := make([]byte, 1500)
	for {
		m, err := c.Read(buf)
		if err != nil {
			return 0, false
		}
		if m >= 8 && buf[0] == 0 { // echo reply
			return time.Since(start), true
		}
	}
}

func icmpChecksum(b []byte) uint16 {
	var s uint32
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	for s>>16 != 0 {
		s = (s & 0xffff) + (s >> 16)
	}
	return ^uint16(s)
}

// RunAdaptive starts the adaptive loop for this tunnel (stops with it).
// It only acts while LowLag is on.
func (t *Tunnel) RunAdaptive(target netip.Addr) {
	if !target.IsValid() {
		return
	}
	go func() {
		tick := time.NewTicker(adaptEvery)
		defer tick.Stop()
		var samples []time.Duration
		tight, calm := false, 0
		var seq uint16
		for {
			select {
			case <-t.stop:
				return
			case <-tick.C:
			}
			t.mu.Lock()
			n := t.tnet
			t.mu.Unlock()
			if n == nil {
				continue
			}
			if !LowLag.Load() {
				samples, tight, calm = nil, false, 0
				continue
			}
			seq++
			rtt, ok := pingOnce(n, target, seq, 1500*time.Millisecond)
			if !ok {
				continue
			}
			samples = append(samples, rtt)
			if len(samples) > adaptWindow {
				samples = samples[1:]
			}
			best := samples[0]
			for _, s := range samples {
				if s < best {
					best = s
				}
			}
			switch {
			case !tight && rtt > best+adaptTighten:
				rcv, snd := tightSizes()
				setSizes(n, rcv, snd)
				tight, calm = true, 0
			case tight && rtt < best+adaptCalm:
				calm++
				if calm >= adaptCalmFor {
					rcv, snd := bufferSizes(true)
					setSizes(n, rcv, snd)
					tight, calm = false, 0
				}
			case tight:
				calm = 0
			}
		}
	}()
}
