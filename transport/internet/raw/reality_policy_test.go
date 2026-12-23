package raw_test

import (
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/common"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core/runtime"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/raw"
	"github.com/xtls/xray-core/transport/internet/reality"
	"github.com/xtls/xray-core/transport/internet/stat"
)

func TestREALITYListenerUsesConfiguredHandshakePolicy(t *testing.T) {
	// Keep Unix socket paths below platform limits, independent of test temp roots.
	dir, err := os.MkdirTemp("/tmp", "reality-policy-")
	common.Must(err)
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "inbound.sock")
	manager, err := policy.New(t.Context(), &policy.Config{Level: map[uint32]*policy.Policy{
		0: {Timeout: &policy.Policy_Timeout{Handshake: &policy.Second{Value: 1}}},
	}})
	common.Must(err)
	ctx := runtime.ContextWithInstance(t.Context(), &runtime.Instance{Policy: manager})
	var admitted atomic.Int32
	listener, err := raw.ListenTCP(ctx, xnet.DomainAddress(path), 0, &internet.MemoryStreamConfig{
		ProtocolSettings: &raw.Config{},
		SecuritySettings: &reality.Config{Type: "tcp", Dest: "127.0.0.1:1", PrivateKey: make([]byte, 32)},
	}, func(_ context.Context, connection stat.Connection) { admitted.Add(1); connection.Close() })
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	start := time.Now()
	client.SetReadDeadline(start.Add(3 * time.Second))
	_, err = client.Read(make([]byte, 1))
	if err != io.EOF || time.Since(start) < 800*time.Millisecond {
		t.Fatalf("expected the level-zero handshake timeout, got %v after %v", err, time.Since(start))
	}
	if admitted.Load() != 0 {
		t.Fatal("admitted silent connection before authentication")
	}
}
