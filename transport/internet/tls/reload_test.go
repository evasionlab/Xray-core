package tls

import (
	"crypto/tls"
	"sync"
	"testing"

	"github.com/xtls/xray-core/common/protocol/tls/cert"
)

func TestLiveCertificatePublication(t *testing.T) {
	makeEntry := func(name string) *Certificate {
		c, _ := cert.MustGenerate(nil, cert.CommonName(name), cert.DNSNames(name))
		return ParseCertificate(c)
	}
	a, b := makeEntry("a.test"), makeEntry("b.test")
	cfg := &Config{Certificate: []*Certificate{a, b}}
	slots := cfg.certificateSlots(false)
	if len(slots) != 2 {
		t.Fatal("missing certificate")
	}
	get := getNewGetCertificateFunc(slots, false)
	first := slots[0].Load()
	slots[0].refresh(&Certificate{Certificate: a.Certificate, Key: b.Key}, true, false)
	if slots[0].Load() != first {
		t.Fatal("mixed generation replaced last good pair")
	}
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 1000; j++ {
				c, e := get(&tls.ClientHelloInfo{ServerName: "b.test"})
				if e != nil || c.Leaf.Subject.CommonName != "b.test" || c.PrivateKey == nil {
					t.Error("incomplete or incorrect SNI selection")
					return
				}
			}
		}()
	}
	for i := 0; i < 40; i++ {
		slots[0].refresh(a, true, false)
		slots[0].refresh(b, true, false)
	}
	wg.Wait()
	if first.Leaf.Subject.CommonName != "a.test" || slots[0].Load().Leaf.Subject.CommonName != "b.test" {
		t.Fatal("handshake snapshot changed or refresh lost")
	}
}
