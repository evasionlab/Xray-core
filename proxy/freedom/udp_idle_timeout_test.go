package freedom

import (
	"context"
	"errors"
	stdnet "net"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/policy"
	proxyman "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/pipe"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/udpdiag"
	"github.com/xtls/xray-core/transport/internet"
)

func TestUDPIdleTimeoutPreservesOtherPolicyFields(t *testing.T) {
	manager := new(policy.Instance)
	h := Handler{config: &Config{}, policyManager: manager}
	baseline := manager.ForLevel(0)
	if got := h.policy(net.Network_UDP); got != baseline {
		t.Fatalf("zero value changed UDP policy: got %+v, want %+v", got, baseline)
	}
	h.config.UdpIdleTimeout = 60
	if got := h.policy(net.Network_TCP); got != baseline {
		t.Fatalf("UDP override changed TCP policy: got %+v, want %+v", got, baseline)
	}
	want := baseline
	want.Timeouts.ConnectionIdle = 60 * time.Second
	if got := h.policy(net.Network_UDP); got != want {
		t.Fatalf("UDP policy: got %+v, want %+v", got, want)
	}
}

func TestUDPIdleTimeoutClosesOnlyAfterTrafficStops(t *testing.T) {
	loopback := &stdnet.UDPAddr{IP: stdnet.IPv4(127, 0, 0, 1)}
	peer, err := stdnet.ListenUDP("udp4", loopback)
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	peerAddr := peer.LocalAddr().(*stdnet.UDPAddr)
	var localAddr *stdnet.UDPAddr
	requestReader, requestWriter := pipe.New()
	responseReader, responseWriter := pipe.New()
	defer requestReader.Interrupt()
	defer responseReader.Interrupt()
	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{
		{Target: net.DestinationFromAddr(peerAddr), Gateway: net.LocalHostIP},
	})
	trace := new(udpdiag.Trace)
	ctx = udpdiag.WithTrace(ctx, trace)
	h := Handler{
		config:        &Config{UdpIdleTimeout: 1},
		policyManager: new(policy.Instance),
		parent:        &proxyman.Handler{StreamSettings: new(internet.MemoryStreamConfig)},
	}
	group := portGroups[udpPortGroup(net.Port(peerAddr.Port))]
	before := UDPRelayEnds()[group]["timer"]
	done := make(chan error, 1)
	go func() {
		done <- h.Process(ctx, &buf.Link{Reader: requestReader, Writer: responseWriter})
	}()
	for i := 0; i < 6; i++ {
		time.Sleep(500 * time.Millisecond)
		if err := requestWriter.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes([]byte{1})}); err != nil {
			t.Fatal(err)
		}
		if err := peer.SetReadDeadline(time.Now().Add(500 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		var data [1]byte
		n, source, err := peer.ReadFromUDP(data[:])
		if err != nil || n != 1 || data[0] != 1 {
			t.Fatalf("active UDP transfer failed at packet %d: %v", i, err)
		}
		if got := session.OutboundsFromContext(ctx)[0].EgressSourceSnapshot(); got != net.DestinationFromAddr(source) {
			t.Fatalf("reported UDP egress = %v, observed %v", got, source)
		}
		if localAddr == nil {
			localAddr = source
		} else if localAddr.Port != source.Port {
			t.Fatalf("outbound port changed while active: got %d, want %d", source.Port, localAddr.Port)
		}
		if _, err := peer.WriteToUDP([]byte{byte(i)}, source); err != nil {
			t.Fatal(err)
		}
		reply, err := responseReader.ReadMultiBufferTimeout(time.Second)
		if err != nil || len(reply) != 1 || reply[0].Len() != 1 || reply[0].Bytes()[0] != byte(i) {
			buf.ReleaseMulti(reply)
			t.Fatalf("UDP reply failed at packet %d: %v", i, err)
		}
		buf.ReleaseMulti(reply)
	}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("idle UDP connection was not closed")
	}
	if got := UDPRelayEnds()[group]["timer"]; got != before+1 {
		t.Fatalf("timer ends: got %d, want %d", got, before+1)
	}
	if got := trace.Result(); got != "timer" {
		t.Fatalf("UDP trace = %q, want timer", got)
	}
	rebound, err := stdnet.ListenUDP("udp4", localAddr)
	if err != nil {
		t.Fatalf("outbound port was not released: %v", err)
	}
	rebound.Close()
}

func TestUDPRelayResult(t *testing.T) {
	for _, tc := range []struct {
		err   error
		fired bool
		want  udpEnd
	}{
		{nil, false, udpCompleted},
		{context.Canceled, true, udpTimer},
		{context.Canceled, false, udpCanceled},
		{context.DeadlineExceeded, true, udpDeadline},
		{errors.New("transport failure"), true, udpFailed},
	} {
		if got := udpResult(tc.err, tc.fired); got != tc.want {
			t.Fatalf("result(%v,%v)=%d want %d", tc.err, tc.fired, got, tc.want)
		}
	}
}

func TestUDPInitialPortGroups(t *testing.T) {
	for port, want := range map[net.Port]string{53: "53", 443: "443", 3478: "3478", 50020: "other", 0: "other"} {
		if got := portGroups[udpPortGroup(port)]; got != want {
			t.Fatalf("port %v grouped as %s", port, got)
		}
	}
}

func TestUDP3478RequestFailureWithoutTrace(t *testing.T) {
	request, _ := pipe.New()
	request.Interrupt()
	response, output := pipe.New()
	defer response.Interrupt()
	ctx := session.ContextWithOutbounds(t.Context(), []*session.Outbound{{
		Target: net.UDPDestination(net.LocalHostIP, 3478), Gateway: net.LocalHostIP,
	}})
	h := Handler{
		config:        &Config{},
		policyManager: new(policy.Instance),
		parent:        &proxyman.Handler{StreamSettings: new(internet.MemoryStreamConfig)},
	}
	before := UDP3478Details()
	if err := h.Process(ctx, &buf.Link{Reader: request, Writer: output}); err == nil {
		t.Fatal("expected interrupted request")
	}
	after := UDP3478Details()
	if after["up_pipe"] != before["up_pipe"]+1 || after["down_pipe"] != before["down_pipe"] {
		t.Fatalf("wrong direction for request failure: before=%v, after=%v", before, after)
	}
}
