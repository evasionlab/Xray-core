package scenarios

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/uuid"
	"golang.org/x/net/proxy"
)

// Run with XRAY_TEST_SING_BOX set to the independent monitoring client.
// Two endpoints built against the same REALITY release miss wire incompatibilities.
func TestVlessVisionIndependentClient(t *testing.T) {
	binary := os.Getenv("XRAY_TEST_SING_BOX")
	if binary == "" {
		t.Skip("set XRAY_TEST_SING_BOX to an absolute sing-box path")
	}
	if !filepath.IsAbs(binary) {
		t.Fatal("expected absolute sing-box path")
	}
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	uid := protocol.NewID(uuid.New())
	port := pickPort(t)
	server := visionRealityServer(realityTarget(t), "localhost", uid, port, key.Bytes(), [][]byte{make([]byte, 8)})
	servers, err := InitializeServerConfigs(server)
	if err != nil {
		t.Fatal(err)
	}
	defer CloseAllServers(servers)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "through-vless") }))
	defer target.Close()
	local := pickPort(t)
	spec := fmt.Sprintf(`{"log":{"disabled":true},"inbounds":[{"type":"socks","listen":"127.0.0.1","listen_port":%d}],
 "outbounds":[{"type":"vless","server":"127.0.0.1","server_port":%d,"uuid":"%s","flow":"xtls-rprx-vision",
 "tls":{"enabled":true,"server_name":"localhost","utls":{"enabled":true,"fingerprint":"chrome"},
 "reality":{"enabled":true,"public_key":"%s","short_id":"0000000000000000"}}}]}`, local, port, uid.String(), base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()))
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, "run", "-c", "stdin")
	cmd.Dir = t.TempDir()
	cmd.Stdin = strings.NewReader(spec)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cancel(); cmd.Wait() }()
	addr := fmt.Sprintf("127.0.0.1:%d", local)
	// Wait only for listener readiness. The payload is sent exactly once.
	for {
		c, e := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if e == nil {
			c.Close()
			break
		}
		if ctx.Err() != nil {
			t.Fatal("sing-box not ready")
		}
		time.Sleep(20 * time.Millisecond)
	}
	socks, err := proxy.SOCKS5("tcp", addr, nil, proxy.Direct)
	if err != nil {
		t.Fatal(err)
	}
	tr := &http.Transport{DialContext: socks.(proxy.ContextDialer).DialContext}
	defer tr.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, "GET", target.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil || string(data) != "through-vless" {
		t.Fatal("VLESS payload did not round-trip")
	}
}
