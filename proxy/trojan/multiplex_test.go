package trojan_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/pipe"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"
)

// The recording dispatcher echoes only in memory. The two Trojan endpoints,
// authentication, multiplex frames and parent admission run over loopback.
type echoDispatcher struct {
	dispatcher.DefaultDispatcher
	parents, children, plain atomic.Int32
}
type recordParent struct {
	routing.Dispatcher
	owner *echoDispatcher
}

func (d *echoDispatcher) WrapInboundDispatcher(inner routing.Dispatcher) routing.Dispatcher {
	return recordParent{inner, d}
}

func (p recordParent) DispatchLink(ctx context.Context, dest xnet.Destination, link *buf.Link) error {
	in := session.InboundFromContext(ctx)
	if dest != xnet.TCPDestination(xnet.DomainAddress("v1.mux.cool"), 9527) || in == nil || in.User == nil || in.User.Email != "fixture" {
		return fmt.Errorf("unexpected or unauthenticated Trojan parent")
	}
	p.owner.parents.Add(1)
	return p.Dispatcher.DispatchLink(ctx, dest, link)
}

func (d *echoDispatcher) Dispatch(_ context.Context, dest xnet.Destination) (*buf.Link, error) {
	if !dest.Address.Family().IsIP() {
		return nil, fmt.Errorf("unexpected plain destination")
	}
	d.plain.Add(1)
	r, w := pipe.New()
	return &buf.Link{Reader: r, Writer: w}, nil
}

func (d *echoDispatcher) DispatchLink(_ context.Context, dest xnet.Destination, link *buf.Link) error {
	if !dest.Address.Family().IsIP() {
		return fmt.Errorf("unexpected child destination")
	}
	d.children.Add(1)
	defer common.Close(link.Writer)
	return buf.Copy(link.Reader, link.Writer)
}

func startTrojan(t *testing.T, raw string, d core.InstanceDispatcher) *core.Instance {
	t.Helper()
	var c conf.Config
	if err := json.Unmarshal([]byte(raw), &c); err != nil {
		t.Fatal(err)
	}
	cfg, err := c.Build()
	if err != nil {
		t.Fatal(err)
	}
	server, err := core.NewWithDispatcher(t.Context(), cfg, d)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	return server
}

func TestTrojanLegacyMultiplexAndOrdinaryTraffic(t *testing.T) {
	for _, tc := range []struct {
		name, settings           string
		parents, children, plain int32
	}{
		{"ordinary", "", 0, 0, 3},
		{"shared", `,"multiplex":{"maxInnerConns":8,"xudpProxyUDP443":"skip"}`, 1, 2, 1},
		{"separate-udp", `,"multiplex":{"maxInnerConns":8,"xudpMaxInnerConns":4,"xudpProxyUDP443":"allow"}`, 2, 3, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			listener, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			port := listener.Addr().(*net.TCPAddr).Port
			_ = listener.Close()
			d := new(echoDispatcher)
			startTrojan(t, fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"trojan","settings":{"users":[{"email":"fixture","password":"loopback"}]}}]}`, port), d)
			client := startTrojan(t, fmt.Sprintf(`{"log":{"loglevel":"none"},"outbounds":[{"protocol":"trojan","settings":{"address":"127.0.0.1","port":%d,"password":"loopback"%s}}]}`, port, tc.settings), nil)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			for i, dest := range []xnet.Destination{
				xnet.TCPDestination(xnet.LocalHostIP, 1234),
				xnet.UDPDestination(xnet.LocalHostIP, 5678),
				xnet.UDPDestination(xnet.LocalHostIP, 443),
			} {
				conn, err := core.Dial(ctx, client, dest)
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				context.AfterFunc(ctx, func() { _ = conn.Close() })
				payload := fmt.Sprintf("loopback-%d", i)
				if _, err := io.WriteString(conn, payload); err != nil {
					t.Fatal(err)
				}
				reply := make([]byte, len(payload))
				if _, err := io.ReadFull(conn, reply); err != nil || string(reply) != payload {
					t.Fatalf("echo on %v failed: %v", dest, err)
				}
			}
			if d.parents.Load() != tc.parents || d.children.Load() != tc.children || d.plain.Load() != tc.plain {
				t.Fatalf("parents/children/plain %d/%d/%d, expected %d/%d/%d", d.parents.Load(), d.children.Load(), d.plain.Load(), tc.parents, tc.children, tc.plain)
			}
		})
	}
}
