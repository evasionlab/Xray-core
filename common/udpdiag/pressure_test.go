package udpdiag

import "testing"

func snapshot() map[string]uint64 { v := map[string]uint64{}; AddWaitEvents(v); return v }

func TestPressureWindow(t *testing.T) {
	for _, tc := range []struct {
		name, state string
		delta       uint64
		unknown     bool
	}{
		{"zero", "bound", 0, false}, {"lost", "bound", 8, false}, {"absent", "detached", 3, false}, {"handoff", "transition", 5, false}, {"unavailable", "bound", 0, true}, {"replaced", "bound", 0, true}, {"wrapped", "bound", 4, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var trace Trace
			if tc.state == "detached" {
				trace.SetDetached(true)
			}
			var calls int
			source := sampleDrops(func() (uint32, bool) {
				calls++
				if tc.name == "wrapped" {
					if calls == 1 {
						return ^uint32(0) - 1, true
					}
					return 2, true
				}
				if calls == 1 {
					return 100, true
				}
				return 100 + uint32(tc.delta), tc.name != "unavailable"
			})
			trace.pressure.source.Store(&source)
			before := snapshot()
			finish := trace.BeginWait()
			if tc.state == "transition" {
				trace.SetDetached(true)
				trace.SetDetached(false)
			}
			if tc.name == "replaced" {
				trace.TrackSocket(nil)
			}
			finish()
			prefix := "response_pressure_" + tc.state + "_"
			want := map[string]uint64{"response_pressure_started": 1}
			if tc.unknown {
				want[prefix+"unknown"] = 1
			} else {
				want[prefix+"measured"] = 1
			}
			if tc.delta != 0 {
				want[prefix+"with_drops"] = 1
				want[prefix+"socket_drops"] = tc.delta
			}
			for k, n := range snapshot() {
				if n-before[k] != want[k] {
					t.Errorf("%s delta=%d want %d", k, n-before[k], want[k])
				}
			}
		})
	}
}
