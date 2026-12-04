package tests

import (
	"testing"

	"github.com/runZeroInc/excrypto/crypto/tls"
)

func TestBasicTLS(t *testing.T) {
	t.Skip("cross-repository TLS trust roots require GOROOT integration")
	c, err := tls.Dial("tcp", "google.com:443", &tls.Config{})
	if err != nil {
		t.Fatalf("tls connection failed: %s", err)
	}
	c.Close()
}
