package multiplex

import (
	"context"
	"testing"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/pipe"
	"github.com/xtls/xray-core/common/session"
)

func TestClientWorkerAdmissionTracksSessionLifecycle(t *testing.T) {
	reader, writer := pipe.New()
	defer writer.Close()
	worker := NewClientWorker(t.Context(), buf.Link{Reader: reader, Writer: buf.Discard}, ClientStrategy{MaxInnerConns: 1, MaxReuseTimes: 2})
	defer worker.Close()
	ctx := testOutboundContext()
	first, second := new(Session), new(Session)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if worker.TryAdmit(cancelled, first) {
		t.Fatal("canceled caller admitted")
	}
	if !worker.TryAdmit(ctx, first) || worker.TryAdmit(ctx, second) {
		t.Fatal("concurrency limit not enforced")
	}
	first.Close()
	if !worker.TryAdmit(ctx, second) {
		t.Fatal("released slot did not reopen admission")
	}
	second.Close()
	if worker.TryAdmit(ctx, new(Session)) {
		t.Fatal("exhausted lifetime limit reopened admission")
	}
}

func TestDispatchPropagatesPhysicalEgress(t *testing.T) {
	source := net.TCPDestination(net.LocalHostIP, 12345)
	physical := new(session.Outbound)
	physical.SetEgressSource(source)
	reader, writer := pipe.New()
	defer writer.Close()
	worker := NewClientWorker(session.ContextWithOutbounds(t.Context(), []*session.Outbound{physical}),
		buf.Link{Reader: reader, Writer: buf.Discard}, ClientStrategy{})
	defer worker.Close()
	for range 2 {
		ctx := testOutboundContext()
		in, out := pipe.New()
		out.Close()
		err := Dispatch(ctx, &buf.Link{Reader: in, Writer: buf.Discard}, func(ctx context.Context, s *Session) error {
			if !worker.TryAdmit(ctx, s) {
				return context.Canceled
			}
			return s.Close()
		})
		if err != nil {
			t.Fatal(err)
		}
		if got := session.OutboundsFromContext(ctx)[0].EgressSourceSnapshot(); got != source {
			t.Fatalf("logical egress %v, want %v", got, source)
		}
	}
}

// Measure the full-pool scan without spawning 6000 physical reader goroutines.
func BenchmarkLargeMuxPicker(b *testing.B) {
	ctx := b.Context()
	workers := make([]ClientWorker, 6000)
	for i := range workers {
		workers[i] = ClientWorker{carrier: &carrier{ctx: ctx, active: 1, count: 1}, strategy: ClientStrategy{MaxInnerConns: 1, MaxReuseTimes: 128}}
	}
	for b.Loop() {
		for i := range workers {
			if workers[i].TryAdmit(ctx, nil) {
				b.Fatal("full worker admitted a child")
			}
		}
	}
}
