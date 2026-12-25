package mux

import (
	"context"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

type pressureDispatcher struct {
	routing.Dispatcher
	link *transport.Link
}

func (d pressureDispatcher) Dispatch(context.Context, net.Destination) (*transport.Link, error) {
	return d.link, nil
}

type pressureCarrier struct{ entered, resume chan struct{} }

func (c pressureCarrier) WriteMultiBuffer(m buf.MultiBuffer) error {
	select {
	case c.entered <- struct{}{}:
	default:
	}
	<-c.resume
	buf.ReleaseMulti(m)
	return nil
}

// An actual dispatch with no socket probe must report unknown, not zero.
func TestPressureDispatch(t *testing.T) {

	id := [8]byte{13, 11, 9, 7}
	defer func() { XUDPManager.Lock(); delete(XUDPManager.Map, id); XUDPManager.Unlock() }()
	r, w := pipe.New(pipe.WithSizeLimit(0))
	suspend := pressureCarrier{make(chan struct{}, 1), make(chan struct{})}
	defer close(suspend.resume)
	defer r.Interrupt()
	worker := &ServerWorker{
		dispatcher:     pressureDispatcher{link: &transport.Link{Reader: r, Writer: buf.Discard}},
		sessionManager: NewSessionManager(), link: &transport.Link{Writer: suspend}}
	first := &buf.BufferedReader{Buffer: buf.MultiBuffer{buf.FromBytes([]byte{0, 1, 42})}}
	meta := &FrameMetadata{GlobalID: id, Target: net.UDPDestination(net.LocalHostIP, 3478), SessionID: 1}
	if err := worker.handleStatusNew(context.Background(), meta, first); err != nil {
		t.Fatal(err)
	}
	write := func() error { b := buf.New(); b.WriteByte(1); return w.WriteMultiBuffer(buf.MultiBuffer{b}) }
	if err := write(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-suspend.entered:
	case <-time.After(time.Second):
		t.Fatal("no frame")
	}
	if err := write(); err != nil {
		t.Fatal(err)
	}
	before := XUDPEvents()
	done := make(chan error, 1)
	go func() { done <- write() }()
	deadline := time.Now().Add(time.Second)
	for XUDPEvents()["response_pressure_started"] == before["response_pressure_started"] {
		if time.Now().After(deadline) {
			t.Fatal("missing wait")
		}
		time.Sleep(time.Millisecond)
	}
	if len(done) != 0 {
		t.Fatal("expected blocked writer")
	}
	worker.sessionManager.Close()
	r.Interrupt()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected interrupt")
		}
	case <-time.After(time.Second):
		t.Fatal("writer stuck")
	}
	after := XUDPEvents()
	k := "response_pressure_transition_unknown"
	if after[k] != before[k]+1 {
		t.Fatal("missing pressure sample on detach")
	}
}
