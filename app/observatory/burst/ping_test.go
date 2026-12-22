package burst

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/tagged"
)

func TestPingClientReturnsErrorWhenTaggedDialerUnavailable(t *testing.T) {
	originalDialer := tagged.Dialer
	tagged.Dialer = nil
	t.Cleanup(func() {
		tagged.Dialer = originalDialer
	})

	client := newPingClient(
		noOpDispatcher{},
		"https://connectivitycheck.gstatic.com/generate_204",
		time.Second,
		"nl",
	)

	delay, err := client.MeasureDelay(context.Background(), http.MethodHead)
	if err == nil {
		t.Fatal("expected unavailable tagged dialer error")
	}
	if delay != rttFailed {
		t.Fatalf("expected rttFailed, got %s", delay)
	}
}

func TestPingClientReturnsErrorWhenDispatcherUnavailable(t *testing.T) {
	originalDialer := tagged.Dialer
	tagged.Dialer = func(context.Context, routing.Dispatcher, net.Destination, string) (net.Conn, error) {
		t.Fatal("dialer should not be called with nil dispatcher")
		return nil, nil
	}
	t.Cleanup(func() {
		tagged.Dialer = originalDialer
	})

	client := newPingClient(
		nil,
		"https://connectivitycheck.gstatic.com/generate_204",
		time.Second,
		"nl",
	)

	delay, err := client.MeasureDelay(context.Background(), http.MethodHead)
	if err == nil {
		t.Fatal("expected unavailable dispatcher error")
	}
	if delay != rttFailed {
		t.Fatalf("expected rttFailed, got %s", delay)
	}
}

type noOpDispatcher struct{}

func (noOpDispatcher) Dispatch(context.Context, net.Destination) (*buf.Link, error) {
	return nil, nil
}

func (noOpDispatcher) DispatchLink(context.Context, net.Destination, *buf.Link) error {
	return nil
}
