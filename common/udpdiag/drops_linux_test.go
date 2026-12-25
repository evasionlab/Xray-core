//go:build udplab && linux && (amd64 || arm64)

package udpdiag

import (
	"net"
	"testing"
	"time"
)

func TestLinuxSocketPressure(t *testing.T) {
	rx, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer rx.Close()
	if err := rx.SetReadBuffer(8192); err != nil {
		t.Fatal(err)
	}
	tx, err := net.DialUDP("udp4", nil, rx.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Close()
	var trace Trace
	trace.TrackSocket(rx)
	src := trace.pressure.source.Load()
	if src == nil {
		t.Fatal("missing raw socket")
	}
	if n, ok := (*src)(); !ok || n != 0 {
		t.Fatalf("initial %v %v", n, ok)
	}
	if err := rx.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	payload := make([]byte, 1200)
	received := make([]byte, len(payload))
	control := trace.BeginWait()
	for i := 0; i < 256; i++ {
		payload[0] = byte(i)
		if _, err := tx.Write(payload); err != nil {
			t.Fatal(err)
		}
		n, err := rx.Read(received)
		if err != nil || n != len(payload) || received[0] != byte(i) {
			t.Fatalf("control %d: n=%d err=%v", i, n, err)
		}
	}
	control()
	if n, ok := (*src)(); !ok || n != 0 {
		t.Fatalf("control drops=%d available=%v", n, ok)
	}
	t.Log("control sent=256 received=256 socket_drops=0")
	baseline := snapshot()
	end := trace.BeginWait()
	for i := 0; i < 256; i++ {
		if _, err := tx.Write(make([]byte, 1200)); err != nil {
			t.Fatal(err)
		}
	}
	end()
	k := "response_pressure_bound_socket_drops"
	if n, ok := (*src)(); !ok || n == 0 || uint64(n) != snapshot()[k]-baseline[k] {
		t.Fatalf("drops %v %v", n, ok)
	}
	lost := snapshot()[k] - baseline[k]
	if err := rx.SetReadDeadline(time.Now().Add(250 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	read := 0
	for {
		n, err := rx.Read(received)
		if e, ok := err.(net.Error); ok && e.Timeout() {
			break
		}
		if err != nil || n != 1200 {
			t.Fatalf("drain n=%d err=%v", n, err)
		}
		read++
	}
	t.Logf("stalled sent=256 received=%d socket_drops=%d", read, lost)
	if read == 0 || uint64(read)+lost != 256 {
		t.Fatal("unaccounted datagrams")
	}
	rx.Close()
	if _, ok := (*src)(); ok {
		t.Fatal("closed socket sampled")
	}
}
