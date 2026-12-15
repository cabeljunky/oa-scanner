package testutil

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/google/go-containerregistry/pkg/registry"
)

// RegistryPassword is the token RelativeRealmRegistry accepts as Basic password.
const RegistryPassword = "oa-token"

// NewRegistry starts an in-memory OCI registry with Referrers API support
// and returns its host:port.
func NewRegistry(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(registry.New(registry.WithReferrersSupport(true)))
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "http://")
}

// RelativeRealmRegistry is an in-memory registry behind the Docker token
// flow that answers 401 with realm="/v2/token", as OpenArtifact did in the
// field ("realm scheme \"\" not allowed"). Basic auth with RegistryPassword
// gets a token.
func RelativeRealmRegistry(t *testing.T) *httptest.Server {
	t.Helper()
	reg := registry.New(registry.WithReferrersSupport(true))
	const tok = "registry-token"
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v2/token" {
			if _, pass, ok := r.BasicAuth(); !ok || pass != RegistryPassword {
				http.Error(rw, "unauthorized", http.StatusUnauthorized)
				return
			}
			rw.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(rw).Encode(map[string]any{"token": tok, "access_token": tok, "expires_in": 600})
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+tok {
			rw.Header().Set("WWW-Authenticate", `Bearer realm="/v2/token",service="openartifact"`)
			http.Error(rw, "unauthorized", http.StatusUnauthorized)
			return
		}
		reg.ServeHTTP(rw, r)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// TokenRegistry is an in-memory registry behind an anonymous Docker token
// flow (like ghcr.io for public images). Tokens counts the token requests.
type TokenRegistry struct {
	Host   string
	Tokens atomic.Int32
}

func NewTokenRegistry(t *testing.T) *TokenRegistry {
	t.Helper()
	tr := &TokenRegistry{}
	inner := registry.New(registry.WithReferrersSupport(true))
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			tr.Tokens.Add(1)
			rw.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(rw).Encode(map[string]any{"token": "anon", "expires_in": 300})
			return
		}
		if r.Header.Get("Authorization") != "Bearer anon" {
			rw.Header().Set("WWW-Authenticate", `Bearer realm="`+srv.URL+`/token",service="test"`)
			rw.WriteHeader(http.StatusUnauthorized)
			return
		}
		inner.ServeHTTP(rw, r)
	}))
	t.Cleanup(srv.Close)
	tr.Host = strings.TrimPrefix(srv.URL, "http://")
	return tr
}

// CountingRegistry wraps an in-memory registry, counts manifest GETs (what
// Docker Hub counts as pulls), manifest HEADs and all requests, and answers
// TOOMANYREQUESTS while Limited is set.
type CountingRegistry struct {
	URL          string
	Host         string
	ManifestGET  atomic.Int32
	ManifestHEAD atomic.Int32
	Requests     atomic.Int32
	Limited      atomic.Bool
}

func NewCountingRegistry(t *testing.T) *CountingRegistry {
	t.Helper()
	c := &CountingRegistry{}
	inner := registry.New(registry.WithReferrersSupport(true))
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		c.Requests.Add(1)
		if c.Limited.Load() && r.URL.Path != "/v2/" {
			rw.Header().Set("Content-Type", "application/json")
			rw.WriteHeader(http.StatusTooManyRequests)
			_, _ = io.WriteString(rw, `{"errors":[{"code":"TOOMANYREQUESTS","message":"You have reached your unauthenticated pull rate limit."}]}`)
			return
		}
		if strings.Contains(r.URL.Path, "/manifests/") {
			switch r.Method {
			case http.MethodGet:
				c.ManifestGET.Add(1)
			case http.MethodHead:
				c.ManifestHEAD.Add(1)
			}
		}
		inner.ServeHTTP(rw, r)
	}))
	t.Cleanup(srv.Close)
	c.URL = srv.URL
	c.Host = strings.TrimPrefix(srv.URL, "http://")
	return c
}
