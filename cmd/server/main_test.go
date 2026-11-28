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
	addr := ":" + l.Addr().String()[strings.LastIndex(l.Addr().String(), ":")+1:]
	if got := healthcheck(addr); got != 0 {
		t.Fatalf("healthy server: exit %d", got)
	}
	status = http.StatusServiceUnavailable
	if got := healthcheck(addr); got != 1 {
		t.Fatalf("unhealthy server: exit %d", got)
	}
	srv.Close()
	if got := healthcheck(addr); got != 1 {
		t.Fatalf("no server: exit %d", got)
	}
}
