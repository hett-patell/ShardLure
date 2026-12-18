package testutil

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

// ProviderMain gives tests real TLS against local fixtures without trusting
// their certificate in the OS or allowing any external dial through the
// default transport. NewTLSServer reuses the same fixture certificate.
func ProviderMain(m *testing.M) {
	fixture := httptest.NewTLSServer(http.NotFoundHandler())
	certificates := x509.NewCertPool()
	certificates.AddCert(fixture.Certificate())
	fixture.Close()

	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{RootCAs: certificates}
	transport.Proxy = nil
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		if host == "localhost" {
			address, host = net.JoinHostPort("127.0.0.1", port), "127.0.0.1"
		}
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			return nil, errors.New("provider fixture rejects non-loopback dial")
		}
		var d net.Dialer
		return d.DialContext(ctx, network, address)
	}
	http.DefaultTransport = transport
	Main(m)
}
