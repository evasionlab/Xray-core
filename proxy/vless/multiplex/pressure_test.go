package multiplex

import (
	"github.com/xtls/xray-core/common/buf"
	"testing"
	"testing/synctest"
)

func TestPressureNativeWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		x := newInboundFlow(t.Context(), [8]byte{1})
		x.limit = 0
		x.telemetry = &xudpTelemetry{}
		w := &flowOutput{x}
		write := func() error { b := buf.New(); b.WriteByte(42); return w.WriteMultiBuffer(buf.MultiBuffer{b}) }
		before := XUDPEvents()
		if err := write(); err != nil {
			t.Fatal(err)
		}
		if XUDPEvents()["response_pressure_started"] != before["response_pressure_started"] {
			t.Fatal("unblocked write sampled")
		}
		done := make(chan error, 1)
		go func() { done <- write() }()
		synctest.Wait()
		if len(done) != 0 {
			t.Fatal("expected blocked writer")
		}
		x.telemetry.trace.SetDetached(true)
		w.Interrupt()
		if <-done == nil {
			t.Fatal("expected interruption")
		}
		k := "response_pressure_transition_unknown"
		if XUDPEvents()[k] != before[k]+1 {
			t.Fatal("missing pressure sample")
		}
	})
}
