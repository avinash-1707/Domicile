package main

import (
	"net"
	"testing"
)

func TestDefaultProxyAddrIsLoopback(t *testing.T) {
	host, _, err := net.SplitHostPort(defaultProxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		t.Fatalf("default proxy address %q is not loopback", defaultProxyAddr)
	}
}

func TestDefaultListenFollowsPublicAddr(t *testing.T) {
	for in, want := range map[string]string{
		"vps.example.com:4433": ":4433",
		"[2001:db8::1]:8443":   ":8443",
		"vps.example.com:443":  ":443",
		"":                     ":443",
	} {
		if got := defaultListen(in); got != want {
			t.Errorf("defaultListen(%q) = %q, want %q", in, got, want)
		}
	}
}
