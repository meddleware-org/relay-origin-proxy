// Provider code: the verifier's connection to the identity provider (discovery document and signing keys), kept apart from the request handling so it can be
// tested with a fake provider and so a failing provider is told apart from a failing caller.

package proxy

import (
	"context"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
	"time"

	"github.com/meddleware-org/identity-contract/verifier"
)

// discoveryTTL is how long a discovery document is reused before the next key fetch reads it again.
const discoveryTTL = time.Hour

// Provider fetches the identity provider's discovery document and key set. Its calls go through a transport that moves the issuer's public origin to
// the in-cluster address, so the verifier never leaves the cluster for them; the issuer string it checks is still the public one.
type Provider struct {
	// client carries the (possibly rewriting) transport and a short timeout.
	client *http.Client
	// issuer is the configured issuer, exactly as the discovery document must name itself.
	issuer string
	// insecure allows http (tests only).
	insecure bool
	// mu guards disc and fetched.
	mu sync.Mutex
	// disc is the cached discovery document.
	disc *verifier.Discovery
	// fetched is when disc was read.
	fetched time.Time
	// failing is true while the last attempt to fetch the key set failed.
	failing atomic.Bool
}

// rewrite sends requests for one origin to another and leaves every other request alone.
type rewrite struct {
	// from is the public origin (scheme://host[:port]) to replace.
	from string
	// to is the in-cluster base URL to use instead.
	to *url.URL
	// next is the transport that makes the call.
	next http.RoundTripper
}

// RoundTrip implements http.RoundTripper.
func (t rewrite) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme+"://"+r.URL.Host == t.from {
		// A copy, so the caller's request is untouched.
		c := r.Clone(r.Context())
		c.URL.Scheme, c.URL.Host = t.to.Scheme, t.to.Host
		c.Host = t.to.Host
		return t.next.RoundTrip(c)
	}
	return t.next.RoundTrip(r)
}

// NewProvider makes the provider client and the key set built on it. `internalBase` may be empty (the public addresses are used).
func NewProvider(issuer, internalBase string, insecure bool, base http.RoundTripper) (*verifier.KeySet, *Provider, error) {
	if base == nil {
		base = http.DefaultTransport
	}
	rt := base
	if internalBase != "" {
		to, err := url.Parse(internalBase)
		if err != nil {
			return nil, nil, err
		}
		pub, err := url.Parse(issuer)
		if err != nil {
			return nil, nil, err
		}
		rt = rewrite{from: pub.Scheme + "://" + pub.Host, to: to, next: base}
	}
	p := &Provider{client: &http.Client{Transport: rt, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, issuer: issuer, insecure: insecure}
	return verifier.NewKeySet(p.fetch), p, nil
}

// fetch reads the discovery document (reused for an hour) and then the key set it names, and records whether that worked.
func (p *Provider) fetch(ctx context.Context) ([]verifier.JWK, error) {
	keys, err := p.fetchKeys(ctx)
	p.failing.Store(err != nil)
	return keys, err
}

// fetchKeys is fetch without the bookkeeping.
func (p *Provider) fetchKeys(ctx context.Context) ([]verifier.JWK, error) {
	p.mu.Lock()
	d := p.disc
	if d == nil || time.Since(p.fetched) > discoveryTTL {
		var err error
		if d, err = verifier.FetchDiscovery(ctx, p.client, p.issuer, p.insecure); err != nil {
			p.mu.Unlock()
			return nil, err
		}
		p.disc, p.fetched = d, time.Now()
	}
	p.mu.Unlock()
	f, err := verifier.FetchJWKS(p.client, d.JWKSURI, p.insecure)
	if err != nil {
		return nil, err
	}
	return f(ctx)
}

// Failing reports whether the last attempt to fetch the key set failed.
func (p *Provider) Failing() bool { return p.failing.Load() }
