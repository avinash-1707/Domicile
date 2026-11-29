package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"runtime/debug"
	"strings"
	"testing"
)

func TestModuleVersion(t *testing.T) {
	for _, c := range []struct {
		bi   *debug.BuildInfo
		ok   bool
		want string
	}{
		{&debug.BuildInfo{Main: debug.Module{Version: "v0.1.0"}}, true, "v0.1.0"},
		{&debug.BuildInfo{Main: debug.Module{Version: "(devel)"}}, true, "dev"},
		{&debug.BuildInfo{}, true, "dev"},
		{nil, false, "dev"},
	} {
		if got := moduleVersion(c.bi, c.ok); got != c.want {
			t.Errorf("moduleVersion(%+v, %v) = %q, want %q", c.bi, c.ok, got, c.want)
		}
	}
}

func TestGroupCommandsAnswerHelp(t *testing.T) {
	var out bytes.Buffer
	for name, run := range map[string]func([]string) error{
		"rule":    func(a []string) error { return runRule(a, &out) },
		"user":    func(a []string) error { return runUser(a, &out) },
		"service": func(a []string) error { return runService(a, strings.NewReader(""), &out) },
		"run":     func(a []string) error { return runRun(context.Background(), a, &out) },
	} {
		out.Reset()
		if err := run([]string{"-h"}); !errors.Is(err, flag.ErrHelp) || !strings.Contains(out.String(), "usage: domicile "+name) {
			t.Errorf("%s -h: err=%v out=%q", name, err, out.String())
		}
	}
}
