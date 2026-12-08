package store

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// -------- Public (anonymous) pull — ADR 0007 --------
//
// A public pattern marks repositories that anyone may pull without
// credentials. It is either an exact repository ("agentics/pks-agent-git") or
// a whole namespace ("agentics/*"). Nothing broader is accepted: "*", "*/*"
// and "*/name" would make every current and future namespace public, which is
// never what an operator means by "publish this image".
//
// The set lives in <data>/public.json as a sorted JSON array. It is tiny and
// read on every anonymous request, so it is kept in memory and refreshed when
// the file's mtime changes (the CLI may edit it from another process via
// `docker exec agent-registry public add …`).

var publicMu sync.Mutex

type publicCache struct {
	modTime  int64
	size     int64
	patterns []string
}

var publicCaches = map[string]*publicCache{}

func (s *Store) publicPath() string {
	return filepath.Join(s.DataDir, "public.json")
}

// NormalizePublicPattern validates a public pattern and returns its canonical
// form. Accepts "owner/name" and "owner/*".
func NormalizePublicPattern(p string) (string, error) {
	p = strings.TrimSpace(p)
	parts := strings.SplitN(p, "/", 2)
	if len(parts) != 2 || !ValidName(parts[0]) {
		return "", ErrInvalidName
	}
	if parts[1] != "*" && !ValidName(parts[1]) {
		return "", ErrInvalidName
	}
	return parts[0] + "/" + parts[1], nil
}

// ListPublic returns the public patterns, sorted. Never nil.
func (s *Store) ListPublic() ([]string, error) {
	publicMu.Lock()
	defer publicMu.Unlock()
	return s.loadPublicLocked()
}

func (s *Store) loadPublicLocked() ([]string, error) {
	path := s.publicPath()
	fi, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		delete(publicCaches, path)
		return []string{}, nil
	}
	if err != nil {
		return nil, err
	}
	if c, ok := publicCaches[path]; ok && c.modTime == fi.ModTime().UnixNano() && c.size == fi.Size() {
		return append([]string{}, c.patterns...), nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var raw []string
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, err
	}
	// Re-validate on load: a hand-edited file must not be able to smuggle in
	// "*" or "*/*" and make the whole registry anonymous.
	patterns := make([]string, 0, len(raw))
	for _, p := range raw {
		if n, err := NormalizePublicPattern(p); err == nil {
			patterns = append(patterns, n)
		}
	}
	sort.Strings(patterns)
	publicCaches[path] = &publicCache{modTime: fi.ModTime().UnixNano(), size: fi.Size(), patterns: patterns}
	return append([]string{}, patterns...), nil
}

func (s *Store) savePublicLocked(patterns []string) error {
	sort.Strings(patterns)
	b, err := json.MarshalIndent(patterns, "", "  ")
	if err != nil {
		return err
	}
	if err := writeFileAtomic(s.publicPath(), append(b, '\n'), 0o644); err != nil {
		return err
	}
	delete(publicCaches, s.publicPath())
	return nil
}

// AddPublic marks a repository (or "owner/*" namespace) as anonymously
// pullable. Idempotent. The repository need not exist yet, so an image can be
// published before its first push.
func (s *Store) AddPublic(pattern string) (string, error) {
	n, err := NormalizePublicPattern(pattern)
	if err != nil {
		return "", err
	}
	publicMu.Lock()
	defer publicMu.Unlock()
	cur, err := s.loadPublicLocked()
	if err != nil {
		return "", err
	}
	for _, p := range cur {
		if p == n {
			return n, nil
		}
	}
	return n, s.savePublicLocked(append(cur, n))
}

// RemovePublic withdraws anonymous pull for exactly this pattern. Returns
// ErrNotFound if it was not public. Removing "owner/name" does not override
// an "owner/*" pattern that also covers it.
func (s *Store) RemovePublic(pattern string) error {
	n, err := NormalizePublicPattern(pattern)
	if err != nil {
		return err
	}
	publicMu.Lock()
	defer publicMu.Unlock()
	cur, err := s.loadPublicLocked()
	if err != nil {
		return err
	}
	out := cur[:0]
	found := false
	for _, p := range cur {
		if p == n {
			found = true
			continue
		}
		out = append(out, p)
	}
	if !found {
		return ErrNotFound
	}
	return s.savePublicLocked(out)
}

// IsPublic reports whether "owner/name" may be pulled anonymously. Any error
// reading the set counts as "not public" — failing closed.
func (s *Store) IsPublic(owner, name string) bool {
	if !ValidName(owner) || !ValidName(name) {
		return false
	}
	patterns, err := s.ListPublic()
	if err != nil {
		return false
	}
	for _, p := range patterns {
		if p == owner+"/"+name || p == owner+"/*" {
			return true
		}
	}
	return false
}

// RepoReferencesBlob reports whether any manifest stored in owner/name
// references digest (or is that digest). Blobs are stored once, globally, by
// digest; this is what keeps a public repository from becoming an anonymous
// door to a private image's layers whose digest someone happens to know.
func (s *Store) RepoReferencesBlob(owner, name, digest string) bool {
	if !ValidDigest(digest) || !ValidName(owner) || !ValidName(name) {
		return false
	}
	dir := filepath.Join(s.repoDir(owner, name), "manifests")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if e.IsDir() || strings.HasSuffix(e.Name(), ".mediatype") {
			continue
		}
		if "sha256:"+e.Name() == digest {
			return true
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		for _, d := range extractDigests(b) {
			if d == digest {
				return true
			}
		}
	}
	return false
}
