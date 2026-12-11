package scenarios

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	stdnet "net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
	"github.com/xtls/xray-core/common/uuid"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf/serial"
	_ "github.com/xtls/xray-core/main/distro/all"
	"github.com/xtls/xray-core/testing/servers/tcp"
	"github.com/xtls/xray-core/testing/servers/udp"
)

type observedQUICPeer struct {
	stdnet.PacketConn
	mu    sync.Mutex
	ports map[int]struct{}
}

func (p *observedQUICPeer) ReadFrom(buf []byte) (int, stdnet.Addr, error) {
	n, addr, err := p.PacketConn.ReadFrom(buf)
	if err == nil {
		p.mu.Lock()
		p.ports[addr.(*stdnet.UDPAddr).Port] = struct{}{}
		p.mu.Unlock()
	}
	return n, addr, err
}

func (p *observedQUICPeer) portCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.ports)
}

func TestVLESSXUDPQUICResumesAfterFreedomIdle(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	certificate, _ := cert.MustGenerate(nil, cert.CommonName("localhost"), cert.DNSNames("localhost"))
	certPEM, keyPEM := certificate.ToPEM()
	identity, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(certPEM) {
		t.Fatal("cannot load test trust root")
	}
	const alpn = "xray-udp-idle-test"
	socket, err := stdnet.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	peer := &observedQUICPeer{PacketConn: socket, ports: make(map[int]struct{})}
	transport := &quic.Transport{Conn: peer}
	defer transport.Close()
	upstream, err := transport.Listen(&tls.Config{
		Certificates: []tls.Certificate{identity},
		NextProtos:   []string{alpn},
	}, &quic.Config{MaxIdleTimeout: 25 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()

	user := uuid.New()
	serverPort, clientPort := tcp.PickPort(), udp.PickPort()
	targetPort := upstream.Addr().(*stdnet.UDPAddr).Port
	startCore := func(raw string) {
		t.Helper()
		config, err := serial.LoadJSONConfig(strings.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		instance, err := core.New(config)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { instance.Close() })
		if err := instance.Start(); err != nil {
			t.Fatal(err)
		}
	}
	startCore(fmt.Sprintf(`{
		"inbounds": [{"listen":"127.0.0.1","port":%d,"protocol":"vless","settings":{"decryption":"none","clients":[{"id":"%s"}]}}],
		"outbounds": [{"protocol":"freedom","settings":{"udpIdleTimeout":2,"finalRules":[{"action":"allow","ip":["127.0.0.1/32"]}]}}]
	}`, serverPort, user.String()))
	startCore(fmt.Sprintf(`{
		"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"dokodemo-door","settings":{"address":"127.0.0.1","port":%d,"network":"udp"}}],
		"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"127.0.0.1","port":%d,"users":[{"id":"%s","encryption":"none"}]}]},
			"mux":{"enabled":true,"concurrency":-1,"xudpConcurrency":8,"xudpProxyUDP443":"allow"}}]
	}`, clientPort, targetPort, serverPort, user.String()))

	serverResult := make(chan error, 1)
	go func() {
		conn, err := upstream.Accept(ctx)
		if err != nil {
			serverResult <- err
			return
		}
		defer conn.CloseWithError(0, "")
		for {
			stream, err := conn.AcceptStream(ctx)
			if err != nil {
				serverResult <- err
				return
			}
			if _, err := io.Copy(stream, stream); err != nil {
				serverResult <- err
				return
			}
			if err := stream.Close(); err != nil {
				serverResult <- err
				return
			}
		}
	}()
	client, err := quic.DialAddr(ctx, fmt.Sprintf("127.0.0.1:%d", clientPort), &tls.Config{
		ServerName: "localhost", RootCAs: roots, NextProtos: []string{alpn},
	}, &quic.Config{MaxIdleTimeout: 25 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseWithError(0, "")

	exchange := func(payload string) {
		t.Helper()
		stream, err := client.OpenStreamSync(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := stream.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(stream, payload); err != nil {
			t.Fatal(err)
		}
		if err := stream.Close(); err != nil {
			t.Fatal(err)
		}
		reply, err := io.ReadAll(stream)
		if err != nil || string(reply) != payload {
			select {
			case serverErr := <-serverResult:
				t.Fatalf("exchange %q: reply=%q error=%v upstream=%v", payload, reply, err, serverErr)
			default:
				t.Fatalf("exchange %q: reply=%q error=%v", payload, reply, err)
			}
		}
	}
	for i := 0; i < 6; i++ {
		exchange(fmt.Sprintf("active-%d", i))
		time.Sleep(600 * time.Millisecond)
	}
	if got := peer.portCount(); got != 1 {
		t.Fatalf("active traffic used %d outbound source ports, want 1", got)
	}
	time.Sleep(5 * time.Second)
	exchange("after-idle")
	if got := peer.portCount(); got != 2 {
		t.Fatalf("resumed traffic used %d outbound source ports, want 2", got)
	}
}
