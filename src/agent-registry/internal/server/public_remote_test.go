package server

import (
	"net/http/httptest"
	"testing"

	"github.com/pksorensen/pks-agent-registry/internal/remote"
)

// The remote admin client must round-trip both pattern forms through the mgmt
// API — "owner/*" included, whose "*" is path-escaped on the wire.
func TestRemoteClientManagesPublicPatterns(t *testing.T) {
	s, st := newTokenServerOnly(t)
	ts := httptest.NewServer(s)
	defer ts.Close()
	c := remote.New(ts.URL, "admin-secret")

	for _, p := range []string{"agentics/*", "tools/pks-agent-git"} {
		got, err := c.AddPublic(p)
		if err != nil || got != p {
			t.Fatalf("AddPublic(%q) = %q, %v", p, got, err)
		}
	}
	list, err := c.ListPublic()
	if err != nil || len(list) != 2 || list[0] != "agentics/*" || list[1] != "tools/pks-agent-git" {
		t.Fatalf("ListPublic = %v, %v", list, err)
	}
	if !st.IsPublic("agentics", "anything") {
		t.Fatal("agentics/* must be stored as a namespace pattern")
	}
	if err := c.RemovePublic("agentics/*"); err != nil {
		t.Fatalf("RemovePublic(agentics/*): %v", err)
	}
	if st.IsPublic("agentics", "anything") {
		t.Fatal("agentics/* must be gone")
	}
	if _, err := c.AddPublic("*/*"); err == nil {
		t.Fatal("AddPublic(*/*) must be refused")
	}
	if _, err := remote.New(ts.URL, "wrong").ListPublic(); err == nil {
		t.Fatal("wrong admin token must fail")
	}
}
