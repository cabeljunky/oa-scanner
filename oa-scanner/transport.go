package main

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// realmFixTransport makes the token realm of a registry's Bearer challenge
// absolute.
//
// OpenArtifact can answer 401 with a relative realm, e.g.
//
//	WWW-Authenticate: Bearer realm="/v2/token",service="openartifact"
//
// (it builds the realm from BASE_URL / the forwarded host). Docker clients
// such as go-containerregistry refuse a realm without a scheme ("realm scheme
// \"\" not allowed"), so pulls and pushes fail. The realm is resolved against
// the URL of the request that got the challenge.
//
// For the OpenArtifact registry itself (pinHost, normally OA_REGISTRY) an
// absolute realm on another host is also pointed back at the host the scanner
// already talks to. OpenArtifact builds the realm from its public BASE_URL
// (e.g. https://artifact.example.com/v2/token), which sends every token
// request out through the reverse proxy. When that proxy has no healthy
// backend (Traefik: 503 "no available server") every pull fails although
// openartifact:8080 answers fine. Keeping the token request on the same host
// avoids that hop and sends the API token only to the registry it belongs to.
// Other registries (ghcr.io, auth.docker.io, ...) are never rewritten.
type realmFixTransport struct {
	base    http.RoundTripper
	pinHost string
}

func newRealmFixTransport(base http.RoundTripper, pinHost string) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	return &realmFixTransport{base: base, pinHost: strings.ToLower(pinHost)}
}

func (t *realmFixTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(req)
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		return resp, err
	}
	values := resp.Header.Values("WWW-Authenticate")
	changed := false
	fixed := make([]string, len(values))
	for i, v := range values {
		fixed[i] = fixRealm(v, req.URL)
		if t.pinHost != "" && strings.EqualFold(req.URL.Host, t.pinHost) {
			fixed[i] = pinRealm(fixed[i], req.URL)
		}
		changed = changed || fixed[i] != v
	}
	if changed {
		resp.Header.Del("WWW-Authenticate")
		for _, v := range fixed {
			resp.Header.Add("WWW-Authenticate", v)
		}
	}
	return resp, nil
}

var realmRe = regexp.MustCompile(`(?i)realm="([^"]*)"`)

// fixRealm returns the challenge with a relative realm made absolute
// against base; an absolute realm is returned unchanged.
func fixRealm(challenge string, base *url.URL) string {
	if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(challenge)), "bearer") {
		return challenge // a Basic realm is a label, not a URL
	}
	m := realmRe.FindStringSubmatchIndex(challenge)
	if m == nil {
		return challenge
	}
	realm := challenge[m[2]:m[3]]
	if u, err := url.Parse(realm); err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" {
		return challenge
	}
	var abs string
	switch {
	case strings.HasPrefix(realm, "/"):
		abs = base.Scheme + "://" + base.Host + realm // "/v2/token"
	case realm == "":
		abs = base.Scheme + "://" + base.Host + "/v2/token"
	default:
		abs = base.Scheme + "://" + strings.TrimPrefix(realm, "//") // "host:port/v2/token"
	}
	return challenge[:m[2]] + abs + challenge[m[3]:]
}

// pinRealm moves an absolute Bearer realm onto base's scheme and host,
// keeping its path and query ("https://public/v2/token" ->
// "http://openartifact:8080/v2/token").
func pinRealm(challenge string, base *url.URL) string {
	if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(challenge)), "bearer") {
		return challenge
	}
	m := realmRe.FindStringSubmatchIndex(challenge)
	if m == nil {
		return challenge
	}
	u, err := url.Parse(challenge[m[2]:m[3]])
	if err != nil || u.Host == "" || strings.EqualFold(u.Host, base.Host) {
		return challenge
	}
	u.Scheme, u.Host = base.Scheme, base.Host
	return challenge[:m[2]] + u.String() + challenge[m[3]:]
}
