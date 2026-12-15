package main

import (
	"net/http"
	"net/url"
	"testing"
)

func TestPinRealm(t *testing.T) {
	base, _ := url.Parse("http://openartifact:8080/v2/your-software-repo/x/manifests/latest")
	tests := []struct{ in, want string }{
		// The field case: OpenArtifact advertises its public URL behind Traefik.
		{`Bearer realm="https://artifact.example.com/v2/token",service="openartifact"`,
			`Bearer realm="http://openartifact:8080/v2/token",service="openartifact"`},
		{`Bearer realm="https://pub.example/v2/token?x=1",service="oa"`,
			`Bearer realm="http://openartifact:8080/v2/token?x=1",service="oa"`},
		{`Bearer realm="http://openartifact:8080/v2/token",service="oa"`,
			`Bearer realm="http://openartifact:8080/v2/token",service="oa"`},
		{`Basic realm="openartifact"`, `Basic realm="openartifact"`},
	}
	for _, tt := range tests {
		if got := pinRealm(tt.in, base); got != tt.want {
			t.Errorf("pinRealm(%s)\n got %s\nwant %s", tt.in, got, tt.want)
		}
	}
}

type fixedChallenge string

func (c fixedChallenge) RoundTrip(*http.Request) (*http.Response, error) {
	h := http.Header{}
	h.Set("WWW-Authenticate", string(c))
	return &http.Response{StatusCode: http.StatusUnauthorized, Header: h, Body: http.NoBody}, nil
}

func TestRealmFixTransport_PinsOnlyTheOpenArtifactRegistry(t *testing.T) {
	const ch = `Bearer realm="https://auth.example/token",service="x"`
	tr := newRealmFixTransport(fixedChallenge(ch), "openartifact:8080")

	get := func(raw string) string {
		req, _ := http.NewRequest(http.MethodGet, raw, nil)
		resp, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp.Header.Get("WWW-Authenticate")
	}
	if got, want := get("http://openartifact:8080/v2/"), `Bearer realm="http://openartifact:8080/token",service="x"`; got != want {
		t.Errorf("OpenArtifact registry: got %s, want %s", got, want)
	}
	// Docker Hub's realm (auth.docker.io) must stay as it is.
	if got := get("https://registry-1.docker.io/v2/"); got != ch {
		t.Errorf("other registry was rewritten: %s", got)
	}
}
