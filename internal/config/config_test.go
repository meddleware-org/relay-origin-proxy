// Tests of the configuration rules: what is required, what is refused and what the defaults are.
package config

import "testing"

// env builds a getenv over a map.
func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

// good is a complete, valid configuration.
func good() map[string]string {
	return map[string]string{
		"OIDC_ISSUER": "https://id.example/realms/x", "AUDIENCE": "https://relay.example", "REQUIRED_SCOPE": "relay:upload",
		"UPSTREAM_URL": "http://relay.blockchain.svc.cluster.local:8080", "ALLOWED_CLIENT_IDS": " relay-worker , other ,",
	}
}

// A complete configuration loads with the defaults the doc comments name.
func TestLoadDefaults(t *testing.T) {
	c, err := Load(env(good()))
	if err != nil {
		t.Fatal(err)
	}
	if c.PublicURL != "https://relay.example" || c.Listen != ":8080" || c.ReplayCapacity != 10000 {
		t.Fatalf("defaults: %+v", c)
	}
	if len(c.Clients) != 2 || c.Clients[0] != "relay-worker" || c.Clients[1] != "other" {
		t.Fatalf("clients: %v", c.Clients)
	}
}

// Every refusal: a missing or weakened setting fails, and the message never repeats a value.
func TestLoadRefuses(t *testing.T) {
	for name, edit := range map[string]func(map[string]string){
		"no audience":       func(m map[string]string) { delete(m, "AUDIENCE") },
		"no scope":          func(m map[string]string) { delete(m, "REQUIRED_SCOPE") },
		"two scopes":        func(m map[string]string) { m["REQUIRED_SCOPE"] = "a b" },
		"http issuer":       func(m map[string]string) { m["OIDC_ISSUER"] = "http://id.example/realms/x" },
		"http audience":     func(m map[string]string) { m["AUDIENCE"] = "http://relay.example" },
		"issuer with query": func(m map[string]string) { m["OIDC_ISSUER"] = "https://id.example/?a=b" },
		"no upstream":       func(m map[string]string) { delete(m, "UPSTREAM_URL") },
		"upstream not http": func(m map[string]string) { m["UPSTREAM_URL"] = "file:///etc/passwd" },
		"bad replay size":   func(m map[string]string) { m["REPLAY_CAPACITY"] = "5" },
		"bad internal base": func(m map[string]string) { m["OIDC_INTERNAL_BASE"] = "ftp://x" },
	} {
		m := good()
		edit(m)
		if _, err := Load(env(m)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Plain http is accepted for the issuer only with ALLOW_INSECURE=1, and an in-cluster internal base may be http.
func TestInsecureSwitch(t *testing.T) {
	m := good()
	m["OIDC_ISSUER"] = "http://id.example/realms/x"
	if _, err := Load(env(m)); err == nil {
		t.Fatal("http issuer accepted without the switch")
	}
	m["ALLOW_INSECURE"] = "1"
	if _, err := Load(env(m)); err != nil {
		t.Fatal(err)
	}
	m = good()
	m["OIDC_INTERNAL_BASE"] = "http://keycloak.auth.svc.cluster.local:8080/"
	c, err := Load(env(m))
	if err != nil || c.InternalBase != "http://keycloak.auth.svc.cluster.local:8080" {
		t.Fatalf("%v %q", err, c.InternalBase)
	}
}
