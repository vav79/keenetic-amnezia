package main

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

func TestReadOnlyEngineAPI(t *testing.T) {
	base, e := os.MkdirTemp("", "ds")
	must(t, e)
	defer os.RemoveAll(base)
	socket := filepath.Join(base, "s")
	// The Android emulator does not support file-backed sockets in its test folder.
	if runtime.GOOS == "linux" && os.Getenv("DOMSET_EMULATOR_TEST") == "1" {
		socket = "@domset-test-" + filepath.Base(base)
	}
	listener, e := net.Listen("unix", socket)
	must(t, e)
	id := strings.Repeat("c", 64)
	var mu sync.Mutex
	calls := 0
	daemon := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		calls++
		if r.Method != "GET" || r.ContentLength != 0 {
			t.Error("non read request")
			http.Error(w, "blocked", 403)
			return
		}
		switch r.URL.RequestURI() {
		case "/v1.45/containers/json?all=1":
			fmt.Fprintf(w, "[{\"Id\":\"%s\",\"Ports\":[{\"PublicPort\":51231,\"Type\":\"udp\"}]}]", id)
		case "/v1.45/containers/" + id + "/json":
			fmt.Fprint(w, "{\"HostConfig\":{\"PortBindings\":{\"3245/udp\":[{\"HostPort\":\"51231\"}]}}}")
		case "/v1.45/networks":
			fmt.Fprint(w, "[{\"IPAM\":{\"Config\":[{\"Subnet\":\"172.26.0.0/16\"}]}}]")
		default:
			t.Error("unexpected endpoint")
			http.Error(w, "blocked", 403)
		}
	})}
	go daemon.Serve(listener)
	defer daemon.Close()
	read := func(path string, dst any) error { return readSocket(socket, path, dst) }
	l := layout{Server: "8.8.8.8", Port: 51871, Segment: 7}
	v, e := audit(l, read, nil)
	must(t, e)
	if v.Containers != 1 || !v.matches(l) {
		t.Fatal("missing proof")
	}
	l.Port = 51231
	if _, e = audit(l, read, nil); e != conflict {
		t.Fatal("missed port")
	}
	mu.Lock()
	defer mu.Unlock()
	if calls != 4 {
		t.Fatal(calls)
	}
}
