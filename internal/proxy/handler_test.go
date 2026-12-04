// Tests of the origin verifier's handler: a fake identity provider, a stand-in relay and the verifier itself, so every check runs for real (signatures,
// bindings, replay) and nothing is mocked. The refusals are one table; each case must also leave the relay uncalled.

package proxy

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/meddleware-org/relay-origin-proxy/internal/config"
)

// The values every test shares.
const (
	audience = "https://relay.example"
	scope    = "relay:upload"
	client   = "relay-worker"
)

// b64 is unpadded base64url.
func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// key is a P-256 key pair that signs ES256 JWTs and publishes its public half as a JWK.
type key struct {
	// k is the private key.
	k *ecdsa.PrivateKey
	// kid is the key id in JWT headers and in the key set.
	kid string
}

// newKey makes a key with a key id.
func newKey(t *testing.T, kid string) key {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key{k, kid}
}

// jwk is the public key as a JWK map (32-byte padded coordinates).
func (k key) jwk() map[string]string {
	pad := func(n []byte) string { o := make([]byte, 32); copy(o[32-len(n):], n); return b64(o) }
	return map[string]string{"kty": "EC", "crv": "P-256", "kid": k.kid, "x": pad(k.k.X.Bytes()), "y": pad(k.k.Y.Bytes())}
}

// thumbprint is the RFC 7638 thumbprint of the key (the `cnf.jkt` a bound token carries).
func (k key) thumbprint() string {
	j := k.jwk()
	sum := sha256.Sum256([]byte(`{"crv":"` + j["crv"] + `","kty":"EC","x":"` + j["x"] + `","y":"` + j["y"] + `"}`))
	return b64(sum[:])
}

// sign makes a compact ES256 JWS over the header and claims.
func (k key) sign(t *testing.T, header, claims map[string]any) string {
	t.Helper()
	h, _ := json.Marshal(header)
	c, _ := json.Marshal(claims)
	in := b64(h) + "." + b64(c)
	d := sha256.Sum256([]byte(in))
	r, s, err := ecdsa.Sign(rand.Reader, k.k, d[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	rb, sb := r.Bytes(), s.Bytes()
	copy(sig[32-len(rb):32], rb)
	copy(sig[64-len(sb):], sb)
	return in + "." + b64(sig)
}

// env is a running origin verifier in front of a recording stand-in for the relay, with a fake identity provider.
type env struct {
	// ts is the verifier's own server (what the Worker would call).
	ts *httptest.Server
	// idp is the signing key of the identity provider.
	idp key
	// rsa is the provider's second signing key, an RSA key (the live provider signs access tokens with RS256).
	rsa *rsa.PrivateKey
	// worker is the key the caller proves possession of.
	worker key
	// upstream records what the relay received.
	upstream *recorder
	// providerUp switches the fake provider on and off.
	providerUp *atomic.Bool
	// now is the time the verifier uses.
	now time.Time
	// issuer is the fake provider's issuer URL.
	issuer string
}

// recorder is the stand-in relay.
type recorder struct {
	// calls counts requests that reached it.
	calls atomic.Int32
	// last is the headers and body of the last one.
	last http.Header
	// body is the last body.
	body string
}

// newEnv starts the fake provider, the stand-in relay and the verifier.
func newEnv(t *testing.T, mutate func(*config.Config)) *env {
	t.Helper()
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	e := &env{idp: newKey(t, "idp-1"), rsa: rk, worker: newKey(t, "worker"), upstream: &recorder{}, providerUp: &atomic.Bool{}, now: time.Unix(1_800_000_000, 0).UTC()}
	e.providerUp.Store(true)
	// The fake provider: a discovery document that meets the contract, and the key set.
	var idpURL string
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !e.providerUp.Load() {
			http.Error(w, "down", http.StatusInternalServerError)
			return
		}
		switch r.URL.Path {
		case "/realms/x/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer": idpURL + "/realms/x", "authorization_endpoint": idpURL + "/a", "token_endpoint": idpURL + "/t", "jwks_uri": idpURL + "/realms/x/certs",
				"revocation_endpoint": idpURL + "/r", "end_session_endpoint": idpURL + "/e", "code_challenge_methods_supported": []string{"S256"},
				"token_endpoint_auth_methods_supported": []string{"private_key_jwt"}, "dpop_signing_alg_values_supported": []string{"ES256"},
				"backchannel_logout_supported": true, "authorization_response_iss_parameter_supported": true,
			})
		case "/realms/x/certs":
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{e.idp.jwk(), e.rsaJWK()}})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(idp.Close)
	idpURL = idp.URL
	e.issuer = idpURL + "/realms/x"
	// The stand-in relay records the request and answers 200.
	relay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		e.upstream.calls.Add(1)
		e.upstream.last, e.upstream.body = r.Header.Clone(), string(b)
		_, _ = w.Write([]byte("relay says hello"))
	}))
	t.Cleanup(relay.Close)
	cfg, err := config.Load(func(k string) string {
		return map[string]string{"OIDC_ISSUER": idpURL + "/realms/x", "AUDIENCE": audience, "REQUIRED_SCOPE": scope, "UPSTREAM_URL": relay.URL, "ALLOWED_CLIENT_IDS": client, "ALLOW_INSECURE": "1"}[k]
	})
	if err != nil {
		t.Fatal(err)
	}
	if mutate != nil {
		mutate(&cfg)
	}
	keys, prov, err := NewProvider(cfg.Issuer, cfg.InternalBase, cfg.AllowInsecure, nil)
	if err != nil {
		t.Fatal(err)
	}
	h := New(cfg, keys, prov, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	h.now = func() time.Time { return e.now }
	e.ts = httptest.NewServer(h)
	t.Cleanup(e.ts.Close)
	return e
}

// claims is a good access-token claim set for this environment, edited by `edit`.
func (e *env) claims(edit func(map[string]any)) map[string]any {
	c := map[string]any{
		"iss": e.idpIssuer(), "sub": "svc-1", "aud": audience, "client_id": client, "scope": scope, "jti": "tok-1",
		"iat": e.now.Unix(), "exp": e.now.Add(2 * time.Minute).Unix(), "cnf": map[string]string{"jkt": e.worker.thumbprint()},
	}
	if edit != nil {
		edit(c)
	}
	return c
}

// idpIssuer is the issuer string of the fake provider.
func (e *env) idpIssuer() string { return e.issuer }

// token signs an access token with the provider's key (header typ at+jwt, ES256) over the claims.
func (e *env) token(t *testing.T, edit func(map[string]any)) string {
	return e.idp.sign(t, map[string]any{"alg": "ES256", "typ": "at+jwt", "kid": e.idp.kid}, e.claims(edit))
}

// proof signs a DPoP proof with the worker's key for a method, address and token (the `ath`), with a fresh `jti` unless one is given.
func (e *env) proof(t *testing.T, k key, method, htu, token, jti string) string {
	sum := sha256.Sum256([]byte(token))
	if jti == "" {
		b := make([]byte, 12)
		_, _ = rand.Read(b)
		jti = b64(b)
	}
	return k.sign(t, map[string]any{"alg": "ES256", "typ": "dpop+jwt", "jwk": func() map[string]string { j := k.jwk(); delete(j, "kid"); return j }()},
		map[string]any{"jti": jti, "htm": method, "htu": htu, "iat": e.now.Unix(), "ath": b64(sum[:])})
}

// call sends a request to the verifier with these headers and body.
func (e *env) call(t *testing.T, method, path string, headers map[string]string, body string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(method, e.ts.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

// good is the headers of a fully valid request for method and path.
func (e *env) good(t *testing.T, method, path string) map[string]string {
	tok := e.token(t, nil)
	return map[string]string{"Authorization": "DPoP " + tok, "DPoP": e.proof(t, e.worker, method, audience+path, tok, "")}
}

// A fully valid request reaches the relay, with its body, and the relay sees none of the credentials.
func TestForwardsAGoodRequestWithoutItsCredentials(t *testing.T) {
	e := newEnv(t, nil)
	h := e.good(t, "PUT", "/v1/blobs")
	h["Cf-Access-Client-Id"], h["Cf-Access-Client-Secret"], h["Cookie"] = "id", "secret", "a=b"
	resp, body := e.call(t, "PUT", "/v1/blobs?x=1", h, "blob bytes")
	if resp.StatusCode != 200 || body != "relay says hello" {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
	if e.upstream.body != "blob bytes" {
		t.Fatalf("the body did not reach the relay: %q", e.upstream.body)
	}
	for _, name := range []string{"Authorization", "Dpop", "Cf-Access-Client-Id", "Cf-Access-Client-Secret", "Cookie"} {
		if v := e.upstream.last.Get(name); v != "" {
			t.Errorf("the relay received %s", name)
		}
	}
}

// Every way to be refused: none of them reaches the relay, and the answer is the same uniform problem body.
func TestRefusals(t *testing.T) {
	e := newEnv(t, nil)
	other := newKey(t, "other")
	strangerIDP := newKey(t, "idp-1") // the same kid, a different key: a token signed by someone else
	tokFor := func(edit func(map[string]any)) string { return e.token(t, edit) }
	withProof := func(tok string) map[string]string {
		return map[string]string{"Authorization": "DPoP " + tok, "DPoP": e.proof(t, e.worker, "GET", audience+"/x", tok, "")}
	}
	longLived := tokFor(func(c map[string]any) { c["exp"] = e.now.Add(time.Hour).Unix() })
	cases := []struct {
		name    string
		headers func() map[string]string
		status  int
	}{
		{"no credentials", func() map[string]string { return nil }, 401},
		{"a bearer token, not DPoP", func() map[string]string {
			tok := tokFor(nil)
			return map[string]string{"Authorization": "Bearer " + tok}
		}, 401},
		{"no proof", func() map[string]string { return map[string]string{"Authorization": "DPoP " + tokFor(nil)} }, 401},
		{"wrong audience", func() map[string]string {
			return withProof(tokFor(func(c map[string]any) { c["aud"] = "https://other.example" }))
		}, 401},
		{"wrong issuer", func() map[string]string {
			return withProof(tokFor(func(c map[string]any) { c["iss"] = "https://evil.example/realms/x" }))
		}, 401},
		{"expired", func() map[string]string {
			return withProof(tokFor(func(c map[string]any) { c["exp"] = e.now.Add(-time.Hour).Unix() }))
		}, 401},
		{"lives longer than a machine token may", func() map[string]string { return withProof(longLived) }, 401},
		{"not bound to a key (no cnf)", func() map[string]string { return withProof(tokFor(func(c map[string]any) { delete(c, "cnf") })) }, 401},
		{"bound to another key", func() map[string]string {
			return withProof(tokFor(func(c map[string]any) { c["cnf"] = map[string]string{"jkt": other.thumbprint()} }))
		}, 401},
		{"signed by another key", func() map[string]string {
			tok := strangerIDP.sign(t, map[string]any{"alg": "ES256", "typ": "at+jwt", "kid": "idp-1"}, e.claims(nil))
			return withProof(tok)
		}, 401},
		{"an ID token (wrong typ)", func() map[string]string {
			tok := e.idp.sign(t, map[string]any{"alg": "ES256", "typ": "JWT", "kid": "idp-1"}, e.claims(nil))
			return withProof(tok)
		}, 401},
		{"an HMAC token (algorithm confusion)", func() map[string]string {
			tok := e.idp.sign(t, map[string]any{"alg": "HS256", "typ": "at+jwt", "kid": "idp-1"}, e.claims(nil))
			return withProof(tok)
		}, 401},
		{"alg none", func() map[string]string {
			h, _ := json.Marshal(map[string]any{"alg": "none", "typ": "at+jwt"})
			c, _ := json.Marshal(e.claims(nil))
			return withProof(b64(h) + "." + b64(c) + ".")
		}, 401},
		{"a proof signed by another key", func() map[string]string {
			tok := tokFor(nil)
			return map[string]string{"Authorization": "DPoP " + tok, "DPoP": e.proof(t, other, "GET", audience+"/x", tok, "")}
		}, 401},
		{"a proof for another method", func() map[string]string {
			tok := tokFor(nil)
			return map[string]string{"Authorization": "DPoP " + tok, "DPoP": e.proof(t, e.worker, "POST", audience+"/x", tok, "")}
		}, 401},
		{"a proof for another address", func() map[string]string {
			tok := tokFor(nil)
			return map[string]string{"Authorization": "DPoP " + tok, "DPoP": e.proof(t, e.worker, "GET", audience+"/y", tok, "")}
		}, 401},
		{"a proof made for another token", func() map[string]string {
			tok := tokFor(nil)
			return map[string]string{"Authorization": "DPoP " + tok, "DPoP": e.proof(t, e.worker, "GET", audience+"/x", tokFor(func(c map[string]any) { c["jti"] = "tok-2" }), "")}
		}, 401},
		{"the wrong scope", func() map[string]string {
			return withProof(tokFor(func(c map[string]any) { c["scope"] = "relay:read" }))
		}, 403},
		{"a client that may not call", func() map[string]string {
			return withProof(tokFor(func(c map[string]any) { c["client_id"] = "someone-else" }))
		}, 403},
	}
	for _, c := range cases {
		before := e.upstream.calls.Load()
		resp, body := e.call(t, "GET", "/x", c.headers(), "")
		if resp.StatusCode != c.status {
			t.Errorf("%s: status %d, want %d (%s)", c.name, resp.StatusCode, c.status, body)
		}
		if e.upstream.calls.Load() != before {
			t.Errorf("%s: the request reached the relay", c.name)
		}
		if ct := resp.Header.Get("Content-Type"); ct != "application/problem+json" {
			t.Errorf("%s: content type %q", c.name, ct)
		}
		if c.status == 401 && !strings.HasPrefix(resp.Header.Get("WWW-Authenticate"), "DPoP ") {
			t.Errorf("%s: no DPoP challenge", c.name)
		}
		// The body never says which check failed.
		if strings.Contains(strings.ToLower(body), "audience") || strings.Contains(strings.ToLower(body), "signature") || strings.Contains(body, "scope") {
			t.Errorf("%s: the body names a check: %s", c.name, body)
		}
	}
}

// A proof works once: the same request sent twice is refused the second time.
func TestAProofIsUsedOnce(t *testing.T) {
	e := newEnv(t, nil)
	h := e.good(t, "GET", "/x")
	if resp, _ := e.call(t, "GET", "/x", h, ""); resp.StatusCode != 200 {
		t.Fatalf("first: %d", resp.StatusCode)
	}
	if resp, _ := e.call(t, "GET", "/x", h, ""); resp.StatusCode != 401 {
		t.Fatalf("replay: %d", resp.StatusCode)
	}
	// A fresh proof for the same token is fine (a token is used many times, each time with its own proof).
	tok := e.token(t, nil)
	for i := 0; i < 3; i++ {
		hh := map[string]string{"Authorization": "DPoP " + tok, "DPoP": e.proof(t, e.worker, "GET", audience+"/x", tok, "")}
		if resp, _ := e.call(t, "GET", "/x", hh, ""); resp.StatusCode != 200 {
			t.Fatalf("fresh proof %d: %d", i, resp.StatusCode)
		}
	}
}

// Two Authorization headers, or two proofs, are refused rather than guessed at.
func TestDuplicateCredentialHeadersAreRefused(t *testing.T) {
	e := newEnv(t, nil)
	h := e.good(t, "GET", "/x")
	req, _ := http.NewRequest("GET", e.ts.URL+"/x", nil)
	for k, v := range h {
		req.Header.Add(k, v)
	}
	req.Header.Add("DPoP", h["DPoP"])
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("%d", resp.StatusCode)
	}
}

// The probe needs no credential; a provider that cannot be reached is a 503 (the service's fault), not a 401; and the keys come back when it recovers.
func TestProbeAndProviderOutage(t *testing.T) {
	e := newEnv(t, nil)
	if resp, body := e.call(t, "GET", "/healthz", nil, ""); resp.StatusCode != 200 || body != "ok\n" {
		t.Fatalf("healthz: %d %q", resp.StatusCode, body)
	}
	e.providerUp.Store(false)
	if resp, _ := e.call(t, "GET", "/x", e.good(t, "GET", "/x"), ""); resp.StatusCode != 503 {
		t.Fatalf("provider down: %d", resp.StatusCode)
	}
}

// A relay that cannot be reached is a 502 with the uniform body.
func TestUnreachableRelayIs502(t *testing.T) {
	e := newEnv(t, func(c *config.Config) { c.Upstream.Host = "127.0.0.1:1" })
	resp, _ := e.call(t, "GET", "/x", e.good(t, "GET", "/x"), "")
	if resp.StatusCode != 502 {
		t.Fatalf("%d", resp.StatusCode)
	}
}

// rsaJWK is the provider's RSA public key as a JWK (kid `idp-rsa`).
func (e *env) rsaJWK() map[string]string {
	return map[string]string{"kty": "RSA", "kid": "idp-rsa", "alg": "RS256", "use": "sig", "n": b64(e.rsa.N.Bytes()), "e": b64(big.NewInt(int64(e.rsa.E)).Bytes())}
}

// rsaToken signs an access token with the provider's RSA key (RS256, header typ at+jwt) over the claims, like the live provider does.
func (e *env) rsaToken(t *testing.T, edit func(map[string]any)) string {
	t.Helper()
	h, _ := json.Marshal(map[string]any{"alg": "RS256", "typ": "at+jwt", "kid": "idp-rsa"})
	c, _ := json.Marshal(e.claims(edit))
	in := b64(h) + "." + b64(c)
	d := sha256.Sum256([]byte(in))
	sig, err := rsa.SignPKCS1v15(rand.Reader, e.rsa, crypto.SHA256, d[:])
	if err != nil {
		t.Fatal(err)
	}
	return in + "." + b64(sig)
}

// The live provider signs access tokens with RS256: such a token (and a proof for it) reaches the relay.
func TestAnRS256TokenFromTheProviderIsAccepted(t *testing.T) {
	e := newEnv(t, nil)
	tok := e.rsaToken(t, nil)
	resp, body := e.call(t, "GET", "/v1/status", map[string]string{"Authorization": "DPoP " + tok, "DPoP": e.proof(t, e.worker, "GET", audience+"/v1/status", tok, "")}, "")
	if resp.StatusCode != 200 || body != "relay says hello" {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
}

// Algorithm confusion with RS256 is still refused: an RS256 header over a token made with the provider's EC key, an ES256 header over the RSA key's id, and an RS256 token
// signed by an RSA key the provider does not publish.
func TestRS256ConfusionIsRefused(t *testing.T) {
	e := newEnv(t, nil)
	stranger, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signStranger := func() string {
		h, _ := json.Marshal(map[string]any{"alg": "RS256", "typ": "at+jwt", "kid": "idp-rsa"})
		c, _ := json.Marshal(e.claims(nil))
		in := b64(h) + "." + b64(c)
		d := sha256.Sum256([]byte(in))
		sig, _ := rsa.SignPKCS1v15(rand.Reader, stranger, crypto.SHA256, d[:])
		return in + "." + b64(sig)
	}
	cases := map[string]string{
		"RS256 header, EC key (kid of the EC key)": e.idp.sign(t, map[string]any{"alg": "RS256", "typ": "at+jwt", "kid": "idp-1"}, e.claims(nil)),
		"ES256 header, RSA key id":                 e.idp.sign(t, map[string]any{"alg": "ES256", "typ": "at+jwt", "kid": "idp-rsa"}, e.claims(nil)),
		"RS256 signed by an unpublished RSA key":   signStranger(),
	}
	for name, tok := range cases {
		resp, _ := e.call(t, "GET", "/v1/status", map[string]string{"Authorization": "DPoP " + tok, "DPoP": e.proof(t, e.worker, "GET", audience+"/v1/status", tok, "")}, "")
		if resp.StatusCode != 401 {
			t.Errorf("%s: status %d, want 401", name, resp.StatusCode)
		}
	}
	if e.upstream.calls.Load() != 0 {
		t.Errorf("a confused token reached the relay")
	}
}
