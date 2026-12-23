package multiplex

import (
	"context"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/pipe"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/udpdiag"
)

type testRoute struct {
	ctx  context.Context
	link *buf.Link
}

func xudpTestWorker(t *testing.T, routes chan<- testRoute) *ServerWorker {
	t.Helper()
	r, w := pipe.New()
	c := newCarrier(t.Context(), buf.Link{Reader: r, Writer: buf.Discard}, time.Minute, false)
	t.Cleanup(func() { c.Close(); w.Close() })
	return &ServerWorker{carrier: c, dispatch: func(ctx context.Context, _ net.Destination, link *buf.Link) error {
		link.Reader.(*inboundFlow).SetUplinkCounter(nil)
		routes <- testRoute{ctx, link}
		return nil
	}}
}

func testPacket(data byte) *buf.BufferedReader {
	return &buf.BufferedReader{Buffer: buf.MultiBuffer{buf.FromBytes([]byte{0, 1, data})}}
}

func readRoute(t *testing.T, routes <-chan testRoute) testRoute {
	t.Helper()
	select {
	case route := <-routes:
		return route
	case <-time.After(time.Second):
		t.Fatal("missing route dispatch")
		return testRoute{}
	}
}

func checkPacket(t *testing.T, route testRoute, payload string, target net.Destination) {
	t.Helper()
	mb, err := route.link.Reader.(buf.TimeoutReader).ReadMultiBufferTimeout(time.Second)
	defer buf.ReleaseMulti(mb)
	if err != nil || len(mb) != 1 || mb.String() != payload || mb[0].UDP == nil || *mb[0].UDP != target {
		t.Fatalf("missing or corrupted datagram for %v: %q, %v", target, mb.String(), err)
	}
}

func cleanupRoute(t *testing.T, id [8]byte) {
	t.Cleanup(func() {
		XUDPManager.Lock()
		x := XUDPManager.Map[id]
		delete(XUDPManager.Map, id)
		XUDPManager.Unlock()
		if x != nil {
			x.expire()
		}
	})
}

func TestXUDPHandoff(t *testing.T) {
	for _, reason := range []string{"active", "peer_end", "mux_end", "request_write", "response_end"} {
		t.Run(reason, func(t *testing.T) {
			id := [8]byte{4, 3, 2, 1}
			cleanupRoute(t, id)
			routes := make(chan testRoute, 2)
			first, next := xudpTestWorker(t, routes), xudpTestWorker(t, routes)
			meta := FrameMetadata{GlobalID: id, Target: net.UDPDestination(net.LocalHostIP, 3478), SessionID: 1, Option: OptionData}
			if err := first.handleStatusNew(t.Context(), &meta, testPacket('a')); err != nil {
				t.Fatal(err)
			}
			route := readRoute(t, routes)
			checkPacket(t, route, "a", meta.Target)
			tr := udpdiag.From(route.ctx)
			if tr == nil || !session.TimeoutOnlyFromContext(route.ctx) {
				t.Fatal("missing persistent trace or timeout-only context")
			}
			events := make(chan udpdiag.Event, 8)
			tr.Observe(func(e udpdiag.Event) { events <- e })
			checkEvent := func(kind, result string, n uint64) {
				t.Helper()
				select {
				case event := <-events:
					if event.Kind != kind || event.Result != result || event.Attempt != n {
						t.Fatalf("unexpected %s event: %+v", kind, event)
					}
				case <-time.After(time.Second):
					t.Fatal("missing", kind, result)
				}
			}
			want := "ok"
			switch reason {
			case "peer_end":
				if err := first.readFrame(t.Context(), &FrameMetadata{SessionStatus: SessionStatusEnd, SessionID: 1}, nil, nil); err != nil {
					t.Fatal(err)
				}
			case "mux_end":
				first.Close()
			case "response_end", "request_write":
				tr.End(context.Canceled, true, false)
				common.Interrupt(route.link.Reader)
				if reason == "response_end" {
					common.Interrupt(route.link.Writer)
				} else {
					meta.SessionStatus = SessionStatusKeep
					if err := first.readFrame(t.Context(), &meta, testPacket('b'), nil); err != nil {
						t.Fatal(err)
					}
				}
				want = "closed_pipe"
			}
			if reason != "active" {
				checkEvent("detach", reason, 0)
			}

			before, handoffs := XUDPEvents(), XUDPHandoffs()
			meta.Target.Port = 53
			meta.SessionStatus = SessionStatusNew
			var attached *udpdiag.Trace
			ctx := udpdiag.WithAttach(t.Context(), func(v *udpdiag.Trace) { attached = v })
			if err := next.handleStatusNew(ctx, &meta, testPacket('c')); err != nil {
				t.Fatal(err)
			}
			checkEvent("attempt", reason, 1)
			checkEvent("handoff", want, 1)
			if want != "ok" {
				route = readRoute(t, routes)
			}
			after := XUDPEvents()
			relay := "unobserved"
			if want == "ok" {
				if after["reused"] != before["reused"]+1 || after["dispatched"] != before["dispatched"] || attached != tr {
					t.Fatal("expected reuse of original route and trace", after)
				}
			} else {
				relay = "timer"
				if after["reuse_failed"] != before["reuse_failed"]+1 || after["dispatched"] != before["dispatched"]+1 || attached != nil || udpdiag.From(route.ctx) == tr {
					t.Fatal("expected a fresh dispatch and trace", after)
				}
			}
			checkPacket(t, route, "c", meta.Target)
			counts := XUDPHandoffs()
			for k, v := range map[string]string{"activity": "unseen", "relay": relay, "detach": reason} {
				key := Handoff{"3478", want, k, v}
				if counts[key] != handoffs[key]+1 {
					t.Fatal(key)
				}
			}
		})
	}
}

func TestMuxUDPDispatchCounters(t *testing.T) {
	// Native admission can happen before a synchronous dispatch completes.
	// Returning successfully must not report it twice. A custom dispatcher
	// can also accept without binding an uplink counter.
	for _, mode := range []string{"native", "custom", "rejected"} {
		t.Run(mode, func(t *testing.T) {
			w := xudpTestWorker(t, nil)
			w.dispatch = func(ctx context.Context, dest net.Destination, link *buf.Link) error {
				if mode == "rejected" {
					return context.Canceled
				}
				if mode == "native" {
					link.Reader.(*inboundFlow).SetUplinkCounter(nil)
				}
				return nil
			}
			x := newInboundFlow(t.Context(), [8]byte{})
			x.dispatchCounter = &xudpEvents.noID
			want := XUDPEvents()["no_id"]
			if mode != "rejected" {
				want++
			}
			w.dispatchFlow(t.Context(), net.UDPDestination(net.LocalHostIP, 53), x, &flowOutput{x})
			if got := XUDPEvents()["no_id"]; got != want {
				t.Fatalf("no_id = %d, want %d", got, want)
			}
		})
	}
}

// A backend error after admission closes one link. Only admission rejection
// returns an error to dispatchFlow, where it intentionally ends the carrier.
func TestXUDPVoiceSurvivesSiblingFailure(t *testing.T) {
	id := [8]byte{9, 8, 7}
	cleanupRoute(t, id)
	upR, upW := pipe.New()
	downR, downW := pipe.New()
	routes := make(chan testRoute, 2)
	server := NewServerWorker(t.Context(), func(ctx context.Context, _ net.Destination, link *buf.Link) error {
		link.Reader.(*inboundFlow).SetUplinkCounter(nil)
		routes <- testRoute{ctx, link}
		return nil
	}, &buf.Link{Reader: upR, Writer: downW})
	defer server.Close()
	client := NewClientWorker(t.Context(), buf.Link{Reader: downR, Writer: upW}, ClientStrategy{})
	defer client.Close()
	replies, output := pipe.New()
	defer replies.Interrupt()
	voice := &Session{target: net.UDPDestination(net.LocalHostIP, 3478), globalID: id, first: true, output: output}
	failed := &Session{target: net.UDPDestination(net.LocalHostIP, 53), first: true, output: buf.Discard}
	if !client.TryAdmit(t.Context(), voice) || !client.TryAdmit(t.Context(), failed) {
		t.Fatal("unable to open two children")
	}
	send := func(w buf.Writer, target net.Destination, payload []byte) {
		t.Helper()
		packet := buf.FromBytes(payload)
		packet.UDP = &target
		if err := w.WriteMultiBuffer(buf.MultiBuffer{packet}); err != nil {
			t.Fatal(err)
		}
	}
	// TURN ChannelData with an RTP header and a short payload.
	turn := []byte{0x41, 0, 0, 16, 0x80, 111, 0, 1, 0, 0, 0, 0, 0, 0, 0, 9, 1, 2, 3, 4}
	send(voice, voice.target, turn)
	call := readRoute(t, routes)
	checkPacket(t, call, string(turn), voice.target)
	send(failed, failed.target, []byte{42})
	other := readRoute(t, routes)
	checkPacket(t, other, "*", failed.target)
	if udpdiag.From(call.ctx) == nil || udpdiag.From(other.ctx) != nil {
		t.Fatal("only identified XUDP should carry a retained trace")
	}
	common.Interrupt(other.link.Reader)
	common.Interrupt(other.link.Writer)
	select {
	case <-failed.WaitClosed():
	case <-time.After(time.Second):
		t.Fatal("missing END for failed child")
	}
	turn[7]++
	send(voice, voice.target, turn)
	checkPacket(t, call, string(turn), voice.target)
	send(call.link.Writer, voice.target, turn)
	mb, err := replies.ReadMultiBufferTimeout(time.Second)
	defer buf.ReleaseMulti(mb)
	if err != nil || mb.String() != string(turn) || server.Closed() || client.Closed() {
		t.Fatalf("TURN/RTP relay lost after sibling failure: %v", err)
	}
}

type testXUDPOwner string

func (k testXUDPOwner) XUDPRouteOwner(context.Context) (any, error) { return k, nil }

type xudpRebindTestKey struct{}

func (k testXUDPOwner) RebindXUDP(ctx context.Context, flow buf.Reader) error {
	if check, ok := ctx.Value(xudpRebindTestKey{}).(func(buf.Reader) error); ok {
		return check(flow)
	}
	return nil
}

func TestXUDPGuardChecksBeforeTakeover(t *testing.T) {
	id := [8]byte{9, 7, 6, 5}
	cleanupRoute(t, id)
	routes := make(chan testRoute, 4)
	meta := FrameMetadata{GlobalID: id, Target: net.UDPDestination(net.LocalHostIP, 3478), SessionID: 1, Option: OptionData}
	owner := WithXUDPOwner(t.Context(), testXUDPOwner("first"))
	first := xudpTestWorker(t, routes)
	if err := first.handleStatusNew(owner, &meta, testPacket('a')); err != nil {
		t.Fatal(err)
	}
	route := readRoute(t, routes)
	checkPacket(t, route, "a", meta.Target)
	for _, ctx := range []context.Context{WithXUDPOwner(t.Context(), testXUDPOwner("other")), t.Context()} {
		if err := xudpTestWorker(t, routes).handleStatusNew(ctx, &meta, testPacket('b')); err == nil {
			t.Fatal("foreign owner accepted")
		}
	}
	denied := context.WithValue(owner, xudpRebindTestKey{}, func(flow buf.Reader) error {
		if flow != route.link.Reader {
			return context.DeadlineExceeded
		}
		return context.Canceled
	})
	if err := xudpTestWorker(t, routes).handleStatusNew(denied, &meta, testPacket('b')); err != context.Canceled {
		t.Fatal("failed handoff changed route", err)
	}
	called := false
	rebind := context.WithValue(owner, xudpRebindTestKey{}, func(buf.Reader) error { called = true; return nil })
	closed := xudpTestWorker(t, routes)
	closed.Close()
	for _, w := range []*ServerWorker{closed, first} {
		if err := w.handleStatusNew(rebind, &meta, testPacket('b')); err == nil || called {
			t.Fatal("unavailable slot took over accounting")
		}
	}
	first.RLock()
	current := first.sessions[meta.SessionID]
	first.RUnlock()
	if current == nil || current.phase != outputOpen {
		t.Fatal("foreign takeover detached original binding")
	}
	next := xudpTestWorker(t, routes)
	if err := next.handleStatusNew(owner, &meta, testPacket('c')); err != nil {
		t.Fatal(err)
	}
	checkPacket(t, route, "c", meta.Target)

	if err := next.readFrame(owner, &FrameMetadata{SessionStatus: SessionStatusEnd, SessionID: 1}, nil, nil); err != nil {
		t.Fatal(err)
	}
	if route.ctx.Err() != nil {
		t.Fatal("detaching a carrier cancelled the route")
	}
	sweepXUDP(time.Now().Add(2 * time.Minute))
	select {
	case <-route.ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("expired guarded route was not cancelled")
	}
}
