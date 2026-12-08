package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/pksorensen/pks-agent-registry/internal/store"
	"github.com/pksorensen/pks-agent-registry/internal/token"
)

// seedImage stores one layer blob and a manifest referencing it in
// owner/name:latest, and returns the layer digest.
func seedImage(t *testing.T, st *store.Store, owner, name, layer string) string {
	t.Helper()
	id, err := st.StartUpload()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.AppendUpload(id, strings.NewReader(layer)); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(layer))
	digest := "sha256:" + hex.EncodeToString(sum[:])
	if err := st.FinalizeUpload(id, digest); err != nil {
		t.Fatal(err)
	}
	manifest := fmt.Sprintf(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar","digest":%q,"size":%d}]}`, digest, len(layer))
	if _, err := st.PutManifest(owner, name, "latest", "application/vnd.oci.image.manifest.v1+json", []byte(manifest)); err != nil {
		t.Fatalf("seed %s/%s: %v", owner, name, err)
	}
	return digest
}

func doAnon(t *testing.T, s *Server, method, path string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, nil)
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	return rec
}

func fetchAnonToken(t *testing.T, s *Server, scopes ...string) (*httptest.ResponseRecorder, *tokenResponse) {
	t.Helper()
	url := "/token?service=" + testService
	for _, sc := range scopes {
		url += "&scope=" + sc
	}
	rec := doAnon(t, s, http.MethodGet, url)
	if rec.Code != http.StatusOK {
		return rec, nil
	}
	var tr tokenResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &tr); err != nil {
		t.Fatalf("token decode: %v", err)
	}
	return rec, &tr
}

func TestAnonymousSubIsNeverAnOwnerName(t *testing.T) {
	if store.ValidName(anonymousSub) {
		t.Fatalf("anonymousSub %q must not be a valid owner name, or it could be granted that owner's namespace", anonymousSub)
	}
}

func TestPublicRepoPullsWithoutCredentials(t *testing.T) {
	s, st := newPermServer(t)
	layer := seedImage(t, st, "agentics", "pks-agent-git", "public layer")
	if _, err := st.AddPublic("agentics/pks-agent-git"); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ method, path string }{
		{http.MethodGet, "/v2/agentics/pks-agent-git/manifests/latest"},
		{http.MethodHead, "/v2/agentics/pks-agent-git/manifests/latest"},
		{http.MethodGet, "/v2/agentics/pks-agent-git/tags/list"},
		{http.MethodGet, "/v2/agentics/pks-agent-git/blobs/" + layer},
		{http.MethodHead, "/v2/agentics/pks-agent-git/blobs/" + layer},
	} {
		if rec := doAnon(t, s, c.method, c.path); rec.Code != http.StatusOK {
			t.Fatalf("anonymous %s %s: want 200, got %d body=%s", c.method, c.path, rec.Code, rec.Body.String())
		}
	}
}

func TestPrivateRepoStillRequiresCredentials(t *testing.T) {
	s, st := newPermServer(t)
	layer := seedImage(t, st, "agentics", "secret", "private layer")
	seedImage(t, st, "agentics", "pks-agent-git", "public layer")
	if _, err := st.AddPublic("agentics/pks-agent-git"); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{
		"/v2/agentics/secret/manifests/latest",
		"/v2/agentics/secret/tags/list",
		"/v2/agentics/secret/blobs/" + layer,
		"/v2/",
		"/v2/_catalog",
	} {
		if rec := doAnon(t, s, http.MethodGet, path); rec.Code != http.StatusUnauthorized {
			t.Fatalf("anonymous GET %s: want 401, got %d", path, rec.Code)
		}
	}
}

// Blobs are stored globally by digest. A public repository must not become an
// anonymous door to a private image's layer whose digest is known.
func TestPublicRepoDoesNotServeForeignBlobs(t *testing.T) {
	s, st := newPermServer(t)
	privateLayer := seedImage(t, st, "agentics", "secret", "private layer")
	seedImage(t, st, "agentics", "pks-agent-git", "public layer")
	if _, err := st.AddPublic("agentics/pks-agent-git"); err != nil {
		t.Fatal(err)
	}
	for _, m := range []string{http.MethodGet, http.MethodHead} {
		if rec := doAnon(t, s, m, "/v2/agentics/pks-agent-git/blobs/"+privateLayer); rec.Code != http.StatusNotFound {
			t.Fatalf("anonymous %s of a foreign blob via public repo: want 404, got %d", m, rec.Code)
		}
	}
}

func TestPublicRepoIsNeverAnonymouslyWritable(t *testing.T) {
	s, st := newTokenServerOnly(t)
	seedImage(t, st, "agentics", "pks-agent-git", "public layer")
	if _, err := st.AddPublic("agentics/pks-agent-git"); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ method, path string }{
		{http.MethodPost, "/v2/agentics/pks-agent-git/blobs/uploads/"},
		{http.MethodPut, "/v2/agentics/pks-agent-git/manifests/latest"},
		{http.MethodDelete, "/v2/agentics/pks-agent-git/manifests/latest"},
	} {
		if rec := doAnon(t, s, c.method, c.path); rec.Code != http.StatusUnauthorized {
			t.Fatalf("anonymous %s %s: want 401, got %d", c.method, c.path, rec.Code)
		}
	}
	// The anonymous token never carries push, even when asked for it…
	_, tr := fetchAnonToken(t, s, "repository:agentics/pks-agent-git:pull,push")
	if tr == nil {
		t.Fatal("anonymous token for a public repo: want 200")
	}
	// …so a write with it is refused.
	for _, c := range []struct{ method, path string }{
		{http.MethodPost, "/v2/agentics/pks-agent-git/blobs/uploads/"},
		{http.MethodPut, "/v2/agentics/pks-agent-git/manifests/latest"},
	} {
		if rec := doBearer(t, s, c.method, c.path, tr.Token); rec.Code != http.StatusUnauthorized {
			t.Fatalf("anonymous-token %s %s: want 401, got %d", c.method, c.path, rec.Code)
		}
	}
}

func newTokenServerOnly(t *testing.T) (*Server, *store.Store) {
	s, st, _, _ := newTokenServer(t)
	return s, st
}

func TestAnonymousTokenGrantsOnlyThePublicPart(t *testing.T) {
	s, st, _, key := newTokenServer(t)
	seedImage(t, st, "agentics", "pks-agent-git", "public layer")
	seedImage(t, st, "agentics", "secret", "private layer")
	if _, err := st.AddPublic("agentics/pks-agent-git"); err != nil {
		t.Fatal(err)
	}

	_, tr := fetchAnonToken(t, s,
		"repository:agentics/pks-agent-git:pull,push",
		"repository:agentics/secret:pull")
	if tr == nil {
		t.Fatal("mixed scopes: want a token for the public part")
	}
	claims, err := token.Verify(tr.Token, &key.PublicKey, tokenIssuer, testService, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if claims.Sub != anonymousSub || claims.Owner != "" {
		t.Fatalf("anonymous token identity: sub=%q owner=%q", claims.Sub, claims.Owner)
	}
	if len(claims.Access) != 1 || claims.Access[0].Name != "agentics/pks-agent-git" ||
		len(claims.Access[0].Actions) != 1 || claims.Access[0].Actions[0] != "pull" {
		t.Fatalf("want exactly pull on the public repo, got %+v", claims.Access)
	}

	// The token pulls the public image end to end…
	if rec := doBearer(t, s, http.MethodGet, "/v2/agentics/pks-agent-git/manifests/latest", tr.Token); rec.Code != http.StatusOK {
		t.Fatalf("anonymous token pull: want 200, got %d", rec.Code)
	}
	// …and nothing else.
	if rec := doBearer(t, s, http.MethodGet, "/v2/agentics/secret/manifests/latest", tr.Token); rec.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous token on private repo: want 401, got %d", rec.Code)
	}

	// Only private scopes, or none: the pre-existing 401.
	if rec, _ := fetchAnonToken(t, s, "repository:agentics/secret:pull"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous token for private repo: want 401, got %d", rec.Code)
	}
	if rec, _ := fetchAnonToken(t, s); rec.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous scope-less token: want 401, got %d", rec.Code)
	}
}

func TestUnpublishingRevokesAnonymousTokensImmediately(t *testing.T) {
	s, st := newTokenServerOnly(t)
	seedImage(t, st, "agentics", "pks-agent-git", "public layer")
	if _, err := st.AddPublic("agentics/pks-agent-git"); err != nil {
		t.Fatal(err)
	}
	_, tr := fetchAnonToken(t, s, "repository:agentics/pks-agent-git:pull")
	if tr == nil {
		t.Fatal("want anonymous token")
	}
	if err := st.RemovePublic("agentics/pks-agent-git"); err != nil {
		t.Fatal(err)
	}
	if rec := doBearer(t, s, http.MethodGet, "/v2/agentics/pks-agent-git/manifests/latest", tr.Token); rec.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous token after unpublish: want 401, got %d", rec.Code)
	}
	if rec := doAnon(t, s, http.MethodGet, "/v2/agentics/pks-agent-git/manifests/latest"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous direct after unpublish: want 401, got %d", rec.Code)
	}
}

// A signed-in principal whose own scopes don't cover a public image must still
// be able to pull it — docker sends credentials whenever it has them.
func TestScopedOwnerCanPullPublicRepo(t *testing.T) {
	s, st, _, key := newTokenServer(t)
	seedImage(t, st, "agentics", "pks-agent-git", "public layer")
	seedImage(t, st, "agentics", "secret", "private layer")
	if _, err := st.CreateOwner("customer", "pw", &store.Permissions{PullScopes: []string{"agentics/pks-agent-marketplace"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddPublic("agentics/pks-agent-git"); err != nil {
		t.Fatal(err)
	}
	if rec := doAuth(t, s, http.MethodGet, "/v2/agentics/pks-agent-git/manifests/latest", "customer", "pw"); rec.Code != http.StatusOK {
		t.Fatalf("scoped owner basic pull of public repo: want 200, got %d", rec.Code)
	}
	if rec := doAuth(t, s, http.MethodGet, "/v2/agentics/secret/manifests/latest", "customer", "pw"); rec.Code != http.StatusForbidden {
		t.Fatalf("scoped owner basic pull of private repo: want 403, got %d", rec.Code)
	}
	_, tr := fetchToken(t, s, "customer", "pw", "repository:agentics/pks-agent-git:pull,push", "repository:agentics/secret:pull")
	if tr == nil {
		t.Fatal("want token")
	}
	claims, err := token.Verify(tr.Token, &key.PublicKey, tokenIssuer, testService, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(claims.Access) != 1 || claims.Access[0].Name != "agentics/pks-agent-git" || strings.Join(claims.Access[0].Actions, ",") != "pull" {
		t.Fatalf("want only pull on the public repo, got %+v", claims.Access)
	}
}

// Bad credentials are a 401, not a quiet downgrade to anonymous.
func TestBadCredentialsOnPublicRepoAreNotDowngraded(t *testing.T) {
	s, st := newTokenServerOnly(t)
	seedImage(t, st, "agentics", "pks-agent-git", "public layer")
	if _, err := st.AddPublic("agentics/pks-agent-git"); err != nil {
		t.Fatal(err)
	}
	if rec := doAuth(t, s, http.MethodGet, "/v2/agentics/pks-agent-git/manifests/latest", "nobody", "wrong"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("bad basic creds: want 401, got %d", rec.Code)
	}
	if rec := doBearer(t, s, http.MethodGet, "/v2/agentics/pks-agent-git/manifests/latest", "not-a-token"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("bad bearer: want 401, got %d", rec.Code)
	}
	if rec, _ := fetchToken(t, s, "nobody", "wrong", "repository:agentics/pks-agent-git:pull"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("bad creds at /token: want 401, got %d", rec.Code)
	}
}

func TestNamespacePatternCoversAllReposOfOwner(t *testing.T) {
	s, st := newPermServer(t)
	seedImage(t, st, "agentics", "one", "layer one")
	seedImage(t, st, "other", "two", "layer two")
	if _, err := st.AddPublic("agentics/*"); err != nil {
		t.Fatal(err)
	}
	if rec := doAnon(t, s, http.MethodGet, "/v2/agentics/one/manifests/latest"); rec.Code != http.StatusOK {
		t.Fatalf("namespace-public repo: want 200, got %d", rec.Code)
	}
	if rec := doAnon(t, s, http.MethodGet, "/v2/other/two/manifests/latest"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("other namespace: want 401, got %d", rec.Code)
	}
}

func TestMgmtPublicRequiresAdminAndRoundTrips(t *testing.T) {
	s, st := newTokenServerOnly(t)
	seedImage(t, st, "agentics", "pks-agent-git", "public layer")

	// Admin token required on every verb.
	for _, c := range []struct{ method, path string }{
		{http.MethodGet, "/_mgmt/public"},
		{http.MethodPut, "/_mgmt/public/agentics/pks-agent-git"},
		{http.MethodDelete, "/_mgmt/public/agentics/pks-agent-git"},
	} {
		if rec := doAnon(t, s, c.method, c.path); rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s without admin token: want 401, got %d", c.method, c.path, rec.Code)
		}
		if rec := doBearer(t, s, c.method, c.path, "wrong"); rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s with wrong admin token: want 401, got %d", c.method, c.path, rec.Code)
		}
	}
	if st.IsPublic("agentics", "pks-agent-git") {
		t.Fatal("unauthenticated mgmt call must not have published anything")
	}

	if rec := doBearer(t, s, http.MethodPut, "/_mgmt/public/agentics/pks-agent-git", "admin-secret"); rec.Code != http.StatusOK {
		t.Fatalf("PUT public: want 200, got %d body=%s", rec.Code, rec.Body.String())
	}
	rec := doBearer(t, s, http.MethodGet, "/_mgmt/public", "admin-secret")
	var body struct {
		Public []string `json:"public"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || len(body.Public) != 1 || body.Public[0] != "agentics/pks-agent-git" {
		t.Fatalf("GET public: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doAnon(t, s, http.MethodGet, "/v2/agentics/pks-agent-git/manifests/latest"); rec.Code != http.StatusOK {
		t.Fatalf("after mgmt PUT, anonymous pull: want 200, got %d", rec.Code)
	}

	// Everything-public patterns are refused.
	for _, p := range []string{"/_mgmt/public/*/*", "/_mgmt/public/*/x", "/_mgmt/public/Agentics/x"} {
		if rec := doBearer(t, s, http.MethodPut, p, "admin-secret"); rec.Code != http.StatusBadRequest {
			t.Fatalf("PUT %s: want 400, got %d", p, rec.Code)
		}
	}

	if rec := doBearer(t, s, http.MethodDelete, "/_mgmt/public/agentics/pks-agent-git", "admin-secret"); rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE public: want 204, got %d", rec.Code)
	}
	if rec := doBearer(t, s, http.MethodDelete, "/_mgmt/public/agentics/pks-agent-git", "admin-secret"); rec.Code != http.StatusNotFound {
		t.Fatalf("DELETE again: want 404, got %d", rec.Code)
	}
	if rec := doAnon(t, s, http.MethodGet, "/v2/agentics/pks-agent-git/manifests/latest"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("after DELETE, anonymous pull: want 401, got %d", rec.Code)
	}
}
