// Tests of the command's health check: the probe that stands in for a shell in an image that has none.
package main

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The health check succeeds against a server that answers 200 and fails against one that does not, or against nothing.
func TestHealthcheck(t *testing.T) {
	// The answer the stand-in server gives; the test changes it between probes.
	status := http.StatusOK
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(status) }))
	// The check always probes 127.0.0.1, so the test server listens there.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv.Listener = l
	srv.Start()
	defer srv.Close()
	// The check takes the listen address as the server reads it (":port"), so only the port is passed.
	addr := ":" + l.Addr().String()[strings.LastIndex(l.Addr().String(), ":")+1:]
	// A server that answers 200 is healthy: exit status 0.
	if got := healthcheck(addr); got != 0 {
		t.Fatalf("healthy server: exit %d", got)
	}
	// Any other answer is unhealthy: exit status 1.
	status = http.StatusServiceUnavailable
	if got := healthcheck(addr); got != 1 {
		t.Fatalf("unhealthy server: exit %d", got)
	}
	// With nothing listening the probe cannot connect, which is also unhealthy.
	srv.Close()
	if got := healthcheck(addr); got != 1 {
		t.Fatalf("no server: exit %d", got)
	}
}
