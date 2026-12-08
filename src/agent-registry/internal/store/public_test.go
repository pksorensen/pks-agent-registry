package store

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPublicPatternsPersistAcrossInstances(t *testing.T) {
	dir := t.TempDir()
	s, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddPublic("agentics/pks-agent-git"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddPublic("agentics/pks-agent-git"); err != nil { // idempotent
		t.Fatal(err)
	}
	if _, err := s.AddPublic("tools/*"); err != nil {
		t.Fatal(err)
	}

	s2, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	got, err := s2.ListPublic()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != "agentics/pks-agent-git" || got[1] != "tools/*" {
		t.Fatalf("persisted patterns: %v", got)
	}
	if !s2.IsPublic("agentics", "pks-agent-git") || !s2.IsPublic("tools", "anything") {
		t.Fatal("persisted patterns must match")
	}
	if s2.IsPublic("agentics", "other") {
		t.Fatal("exact pattern must not cover siblings")
	}
	if err := s2.RemovePublic("agentics/pks-agent-git"); err != nil {
		t.Fatal(err)
	}
	if s.IsPublic("agentics", "pks-agent-git") {
		t.Fatal("removal through another instance must be seen (file is the source of truth)")
	}
}

func TestPublicPatternValidation(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"*", "*/*", "*/name", "agentics", "agentics/", "Agentics/x", "a/b/c", "agentics/x*"} {
		if _, err := s.AddPublic(bad); err == nil {
			t.Fatalf("AddPublic(%q) must be rejected", bad)
		}
	}
	if err := s.RemovePublic("agentics/nothing"); err != ErrNotFound {
		t.Fatalf("RemovePublic of a non-public repo: want ErrNotFound, got %v", err)
	}
}

// A hand-edited public.json must not be able to make everything public.
func TestHandEditedWildcardIsIgnored(t *testing.T) {
	dir := t.TempDir()
	s, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "public.json"), []byte(`["*", "*/*", "agentics/ok"]`), 0o644); err != nil {
		t.Fatal(err)
	}
	if s.IsPublic("other", "thing") {
		t.Fatal("wildcard in public.json must be ignored")
	}
	if !s.IsPublic("agentics", "ok") {
		t.Fatal("valid entry next to a bad one must still apply")
	}
}

// The CLI may edit public.json from another process (`docker exec … public
// remove`); the running server must see it without a restart.
func TestPublicSetSeesEditsFromAnotherProcess(t *testing.T) {
	dir := t.TempDir()
	s, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddPublic("agentics/pks-agent-git"); err != nil {
		t.Fatal(err)
	}
	if !s.IsPublic("agentics", "pks-agent-git") { // primes the cache
		t.Fatal("want public")
	}
	// Bypass the store entirely, as a separate process would.
	if err := os.WriteFile(filepath.Join(dir, "public.json"), []byte(`["tools/*"]`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if s.IsPublic("agentics", "pks-agent-git") {
		t.Fatal("removal written by another process must be seen")
	}
	if !s.IsPublic("tools", "x") {
		t.Fatal("addition written by another process must be seen")
	}
}
