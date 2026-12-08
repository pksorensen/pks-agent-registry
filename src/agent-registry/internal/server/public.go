package server

import (
	"context"
	"errors"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/pksorensen/pks-agent-registry/internal/store"
	"github.com/pksorensen/pks-agent-registry/internal/token"
)

// Public (anonymous) pull — ADR 0007.
//
// A repository an operator has marked public may be pulled by anyone, with no
// credentials, through both of the paths a client may take:
//
//   - the Distribution token flow docker uses: /token without credentials
//     mints a pull-only token covering exactly the public part of the
//     requested scopes (anonymousSub, no owner namespace);
//   - a direct GET/HEAD on /v2/<repo>/… with no Authorization header at all.
//
// Everything else is unchanged: push is never public, /v2/ and /v2/_catalog
// still require credentials (docker reads the /v2/ 401 as "go get a token"),
// and a request that carries credentials which fail is still a 401 — it is
// never quietly downgraded to anonymous.

// anonymousSub is the subject of tokens minted for anonymous pulls. It must
// not be a valid owner name (it contains ':'): bearerPrincipal names the
// principal after sub when owner is empty, and CanPull grants an owner its
// whole namespace by name — so a sub like "anonymous" would hand out a
// namespace the day someone created an owner called that.
const anonymousSub = "anonymous:public"

type ctxKeyPublicT struct{}

// ctxKeyPublic marks a read that is allowed *only* because the repository is
// public (as opposed to the principal's own permissions). Such reads are held
// to the stricter blob rule in publicBlobAllowed.
var ctxKeyPublic ctxKeyPublicT

func contextWithPublicOnly(ctx context.Context) context.Context {
	return context.WithValue(ctx, ctxKeyPublic, true)
}

func isPublicOnly(ctx context.Context) bool {
	v, _ := ctx.Value(ctxKeyPublic).(bool)
	return v
}

// anonymousPublicOwner is the principal an anonymous public read runs as. It is
// deliberately non-nil: a nil owner means "full read access" (the trusted-proxy
// operator path) to CanPull and handleCatalog.
func anonymousPublicOwner(owner, name string) *store.Owner {
	return &store.Owner{Name: anonymousSub, Permissions: &store.Permissions{PullScopes: []string{owner + "/" + name}}}
}

// tryAnonymousPublic serves a credential-less GET/HEAD on a public repository.
// It reports false — and writes nothing — when the request is not one, so the
// caller falls through to normal authentication. The trusted-proxy operator
// path is checked first by the caller and keeps its existing semantics.
func (s *Server) tryAnonymousPublic(w http.ResponseWriter, r *http.Request, next http.HandlerFunc) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	if r.Header.Get("Authorization") != "" {
		return false
	}
	owner, name := r.PathValue("owner"), r.PathValue("name")
	if owner == "" || name == "" || !s.cfg.Store.IsPublic(owner, name) {
		return false
	}
	ctx := contextWithOwner(r.Context(), anonymousPublicOwner(owner, name))
	ctx = contextWithPublicOnly(ctx)
	s.servePublicRead(w, r.WithContext(ctx), next)
	return true
}

// servePublicRead runs next for a read that is authorized by the public flag
// alone. Blobs are stored globally by digest, so a blob read through a public
// repository must be referenced by one of that repository's manifests —
// otherwise any private layer whose digest leaked would be fetchable
// anonymously by naming it under a public repo path.
func (s *Server) servePublicRead(w http.ResponseWriter, r *http.Request, next http.HandlerFunc) {
	owner, name := r.PathValue("owner"), r.PathValue("name")
	if digest := r.PathValue("digest"); digest != "" && strings.Contains(r.URL.Path, "/blobs/") {
		if !s.cfg.Store.RepoReferencesBlob(owner, name, digest) {
			writeError(w, http.StatusNotFound, CodeBlobUnknown, "blob not found")
			return
		}
	}
	next(w, r)
}

// publicGrant returns the pull access for every requested repository that is
// public. Push is never granted here.
func (s *Server) publicGrant(requested []token.Access) []token.Access {
	var out []token.Access
	for _, req := range requested {
		owner, name, err := store.ParseRepo(req.Name)
		if err != nil || !s.cfg.Store.IsPublic(owner, name) {
			continue
		}
		for _, a := range req.Actions {
			if a == "pull" {
				out = append(out, token.Access{Type: "repository", Name: req.Name, Actions: []string{"pull"}})
				break
			}
		}
	}
	return out
}

// grantWithPublic is grantAccess plus pull on public repositories, so a
// signed-in principal with narrow scopes (a customer, a CI binding) can still
// pull a public image while docker is sending its credentials.
func (s *Server) grantWithPublic(p *principal, requested []token.Access) []token.Access {
	granted := grantAccess(p, requested)
	for _, pub := range s.publicGrant(requested) {
		merged := false
		for i := range granted {
			if granted[i].Name != pub.Name {
				continue
			}
			merged = true
			has := false
			for _, a := range granted[i].Actions {
				if a == "pull" {
					has = true
				}
			}
			if !has {
				granted[i].Actions = append([]string{"pull"}, granted[i].Actions...)
			}
		}
		if !merged {
			granted = append(granted, pub)
		}
	}
	return granted
}

// handleAnonymousToken answers /token for a request with no credentials. It
// mints a pull-only token for the public part of the requested scopes; if no
// requested scope is public it returns the same 401 as before this feature, so
// non-public repositories behave exactly as they did.
func (s *Server) handleAnonymousToken(w http.ResponseWriter, r *http.Request) {
	var granted []token.Access
	if r.Header.Get("Authorization") == "" {
		granted = s.publicGrant(parseScopes(r))
	}
	if len(granted) == 0 {
		w.Header().Set("WWW-Authenticate", `Basic realm="registry-token"`)
		writeError(w, http.StatusUnauthorized, CodeUnauthorized, "authentication required")
		return
	}
	jwt, expiresIn, issuedAt, err := token.Mint(s.cfg.TokenKey, s.cfg.TokenKid, tokenIssuer, s.service(), anonymousSub, "", granted, time.Now())
	if err != nil {
		writeError(w, http.StatusInternalServerError, CodeUnsupported, "token minting failed")
		return
	}
	names := make([]string, 0, len(granted))
	for _, g := range granted {
		names = append(names, g.Name)
	}
	log.Printf("token: anonymous public pull granted repos=%s ip=%s", strings.Join(names, ","), clientIP(r))
	writeJSON(w, http.StatusOK, map[string]any{
		"token":        jwt,
		"access_token": jwt,
		"expires_in":   expiresIn,
		"issued_at":    issuedAt.Format(time.RFC3339),
	})
}

// --- management API ---

func (s *Server) handleMgmtPublicList(w http.ResponseWriter, r *http.Request) {
	patterns, err := s.cfg.Store.ListPublic()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"public": patterns})
}

func (s *Server) handleMgmtPublicAdd(w http.ResponseWriter, r *http.Request) {
	p, err := s.cfg.Store.AddPublic(r.PathValue("owner") + "/" + r.PathValue("name"))
	if errors.Is(err, store.ErrInvalidName) {
		http.Error(w, `invalid pattern: use "owner/name" or "owner/*"`, http.StatusBadRequest)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	log.Printf("mgmt: %s marked public (anonymous pull) ip=%s", p, clientIP(r))
	writeJSON(w, http.StatusOK, map[string]any{"pattern": p})
}

func (s *Server) handleMgmtPublicRemove(w http.ResponseWriter, r *http.Request) {
	p := r.PathValue("owner") + "/" + r.PathValue("name")
	err := s.cfg.Store.RemovePublic(p)
	if errors.Is(err, store.ErrInvalidName) {
		http.Error(w, `invalid pattern: use "owner/name" or "owner/*"`, http.StatusBadRequest)
		return
	}
	if errors.Is(err, store.ErrNotFound) {
		http.Error(w, "not public", http.StatusNotFound)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	log.Printf("mgmt: %s no longer public ip=%s", p, clientIP(r))
	w.WriteHeader(http.StatusNoContent)
}
