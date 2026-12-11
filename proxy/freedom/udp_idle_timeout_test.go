package freedom

import (
	"context"
	"errors"
	stdnet "net"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/pipe"
)

func TestUDPIdleTimeoutPreservesOtherPolicyFields(t *testing.T) {
	manager := policy.DefaultManager{}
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

type udpIdleTestDialer struct {
	conn stdnet.Conn
}

func (d udpIdleTestDialer) Dial(context.Context, net.Destination) (stat.Connection, error) {
	return d.conn, nil
}

func (udpIdleTestDialer) DestIpAddress() net.IP { return nil }

func (udpIdleTestDialer) SetOutboundGateway(context.Context, *session.Outbound) {}

func TestUDPIdleTimeoutClosesOnlyAfterTrafficStops(t *testing.T) {
	loopback := &stdnet.UDPAddr{IP: stdnet.IPv4(127, 0, 0, 1)}
	peer, err := stdnet.ListenUDP("udp4", loopback)
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	conn, err := stdnet.ListenUDP("udp4", loopback)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	peerAddr := peer.LocalAddr().(*stdnet.UDPAddr)
	localAddr := conn.LocalAddr().(*stdnet.UDPAddr)
	requestReader, requestWriter := pipe.New()
	responseReader, responseWriter := pipe.New()
	defer requestReader.Interrupt()
	defer responseReader.Interrupt()
	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{
		{Target: net.DestinationFromAddr(peerAddr)},
	})
	ctx = session.ContextWithTimeoutOnly(ctx, true)
	h := Handler{config: &Config{UdpIdleTimeout: 1}, policyManager: policy.DefaultManager{}}
	done := make(chan error, 1)
	go func() {
		dialer := udpIdleTestDialer{&internet.PacketConnWrapper{PacketConn: conn, Dest: peerAddr}}
		done <- h.Process(ctx, &transport.Link{Reader: requestReader, Writer: responseWriter}, dialer)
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
		if n, _, err := peer.ReadFromUDP(data[:]); err != nil || n != 1 || data[0] != 1 {
			t.Fatalf("active UDP transfer failed at packet %d: %v", i, err)
		}
	}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("idle UDP connection was not closed")
	}
	if _, err := conn.WriteToUDP([]byte{1}, peerAddr); !errors.Is(err, stdnet.ErrClosed) {
		t.Fatalf("outbound socket was not closed: %v", err)
	}
	rebound, err := stdnet.ListenUDP("udp4", localAddr)
	if err != nil {
		t.Fatalf("outbound port was not released: %v", err)
	}
	rebound.Close()
}
