package jose

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/krakend/go-auth0/v2"
	"github.com/luraproject/lura/v3/config"
	"github.com/luraproject/lura/v3/logging"
)

func TestJWKClient_globalCache(t *testing.T) {
	jwk := []byte(`{ "keys": [{
		"kty": "RSA",
		"e": "AQAB",
		"use": "sig",
		"kid": "8-2-2PBmlHKMo5tizxp-uw9pFrQQamfa1M1ZYMrAFZI",
		"alg": "RS256",
		"n": "n6p2fLU7PLwMvJ-xeukn-f5wrAdyZ0ZaFa6kanQzVBofacLs2l4FVe6_bcjw4VGWM2Ct3WgelZQUYVkFbqePODpMnV0lV8U4hxbIpMEJOJqY3tK48_PBIdEkl02DN8LaucK1Y7GpOlUZFrWAOM68TyWJTjkyc-yx0ibu2MFaGQoXacV7239Yei_x68iGBpQa2f9SYv8U5nJINdI1CuyccQp991qeskJATgn-UVqQfOfHDsUA2qud2yNOf5QKkvqqPEH_IXuTtPcf_yzVuco9rhhUW8q5bC4R0BxjCv9w4b-Q_UKjKEXQK5UlAuiWqWgmQbQO9Ne94EDFpjlkCtil2Q"
	}]}`)

	var count uint64
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		// Content-Type defined in https://datatracker.ietf.org/doc/html/rfc7517#section-8.5.1
		w.Header().Add("Content-Type", "application/jwk-set+json")
		atomic.AddUint64(&count, 1)
		w.Write(jwk)
	}))

	defer backend.Close()
	opts := JWKClientOptions{
		JWKClientOptions: auth0.JWKClientOptions{
			URI: backend.URL,
		},
	}
	te := auth0.FromMultiple(
		auth0.RequestTokenExtractorFunc(auth0.FromHeader),
	)
	cfg := config.ExtraConfig{
		ValidatorNamespace: map[string]interface{}{
			"shared_cache_duration": 3,
		},
	}
	if err := SetGlobalCacher(logging.NoOp, cfg); err != nil {
		t.Error(err)
		return
	}
	for i := 0; i < 10; i++ {
		client := NewJWKClientWithCache(
			opts,
			te,
			NewGlobalMemoryKeyCacherWithURI(1*time.Second, auth0.MaxCacheSizeNoCheck, opts.KeyIdentifyStrategy, opts.URI),
		)
		if _, err := client.GetKey("8-2-2PBmlHKMo5tizxp-uw9pFrQQamfa1M1ZYMrAFZI"); err != nil {
			t.Error(err)
			return
		}
	}
	if count != 1 {
		t.Errorf("invalid count %d", count)
		return
	}
	<-time.After(4 * time.Second)
	for i := 0; i < 10; i++ {
		client := NewJWKClientWithCache(
			opts,
			te,
			NewGlobalMemoryKeyCacherWithURI(1*time.Second, auth0.MaxCacheSizeNoCheck, opts.KeyIdentifyStrategy, opts.URI),
		)
		if _, err := client.GetKey("8-2-2PBmlHKMo5tizxp-uw9pFrQQamfa1M1ZYMrAFZI"); err != nil {
			t.Error(err)
			return
		}
	}
	if count != 2 {
		t.Errorf("invalid count %d", count)
	}
}

// TestJWKClient_failedKeyCooldown_sharedCache checks that the lookups during the cooldown do
// not add the set downloaded when it started to the local and global caches again, which
// would renew there the keys the provider may have removed since then.
func TestJWKClient_failedKeyCooldown_sharedCache(t *testing.T) {
	var downloads uint32
	ts := httptest.NewServer(jwkEndpointWithCounter("public", &downloads))
	defer ts.Close()

	kc := &GMemoryKeyCacher{
		MemoryKeyCacher: NewMemoryKeyCacher(time.Minute, -1, "kid"),
		Global:          GlobalCacher{kc: NewMemoryKeyCacher(time.Minute, -1, "kid"), mu: new(sync.RWMutex)},
		uri:             ts.URL,
	}
	client := NewJWKClientWithCache(
		JWKClientOptions{
			JWKClientOptions: auth0.JWKClientOptions{URI: ts.URL},
			UnknownKeysTTL:   "10s",
		},
		nil,
		kc,
	)

	if _, err := client.GetKey("unknown"); err != ErrNoKeyFound {
		t.Errorf("unknown key: have error %v, want %v", err, ErrNoKeyFound)
	}
	// drop a downloaded key from both caches, as if it had expired
	globalID := kc.globalScope() + "p256"
	if _, ok := kc.Global.kc.entries[globalID]; !ok {
		t.Fatal("the downloaded key is not in the global cache")
	}
	delete(kc.entries, "p256")
	delete(kc.Global.kc.entries, globalID)

	if _, err := client.GetKey("unknown-2"); err != ErrNoKeyFound {
		t.Errorf("unknown key during the cooldown: have error %v, want %v", err, ErrNoKeyFound)
	}
	if _, err := client.GetKey("p256"); err != nil {
		t.Errorf("key in the downloaded set during the cooldown: unexpected error: %s", err)
	}
	if _, ok := kc.entries["p256"]; ok {
		t.Error("the lookups during the cooldown added the key to the local cache")
	}
	if _, ok := kc.Global.kc.entries[globalID]; ok {
		t.Error("the lookups during the cooldown added the key to the global cache")
	}
	if have := atomic.LoadUint32(&downloads); have != 1 {
		t.Errorf("have %d downloads, want 1", have)
	}
}

// TestJWKClient_sharedCache checks how two clients for the same JWK url, as two endpoints
// validating tokens from the same provider, share the global cache with the cooldown.
func TestJWKClient_sharedCache(t *testing.T) {
	t.Run("key downloaded by one client is served to the other", func(t *testing.T) {
		jwk, uri := newRotatingJWKServer(t, "symmetric")
		a, b := sharedCacheClients(uri)

		if _, err := a.GetKey("sim1"); err != nil {
			t.Fatalf("client a: unexpected error: %s", err)
		}
		if _, err := b.GetKey("sim2"); err != nil {
			t.Fatalf("client b: unexpected error: %s", err)
		}
		if have := atomic.LoadUint32(&jwk.downloads); have != 1 {
			t.Errorf("have %d downloads, want 1", have)
		}
	})

	t.Run("cooldown of one client does not hold the other", func(t *testing.T) {
		jwk, uri := newRotatingJWKServer(t, "symmetric")
		a, b := sharedCacheClients(uri)

		for i := 0; i < 5; i++ {
			if _, err := a.GetKey(fmt.Sprintf("unknown-a-%d", i)); err != ErrNoKeyFound {
				t.Errorf("client a, lookup #%d: have error %v, want %v", i, err, ErrNoKeyFound)
			}
		}
		if have := atomic.LoadUint32(&jwk.downloads); have != 1 {
			t.Errorf("client a: have %d downloads, want 1", have)
		}
		if _, err := b.GetKey("unknown-b"); err != ErrNoKeyFound {
			t.Errorf("client b: have error %v, want %v", err, ErrNoKeyFound)
		}
		if have := atomic.LoadUint32(&jwk.downloads); have != 2 {
			t.Errorf("client b did not download the set: have %d downloads, want 2", have)
		}
	})

	t.Run("key published during the cooldown of one client and downloaded by the other", func(t *testing.T) {
		jwk, uri := newRotatingJWKServer(t, "symmetric")
		a, b := sharedCacheClients(uri)

		if _, err := a.GetKey("unknown"); err != ErrNoKeyFound {
			t.Errorf("client a: have error %v, want %v", err, ErrNoKeyFound)
		}
		jwk.name.Store("public")
		if _, err := b.GetKey("p256"); err != nil {
			t.Fatalf("client b: unexpected error: %s", err)
		}
		if _, err := a.GetKey("p256"); err != nil {
			t.Errorf("client a in cooldown: unexpected error: %s", err)
		}
		if have := atomic.LoadUint32(&jwk.downloads); have != 2 {
			t.Errorf("have %d downloads, want 2", have)
		}
	})
}

// sharedCacheClients returns two clients for uri, with a 10s cooldown, sharing a global cache
// isolated from the one SetGlobalCacher sets.
func sharedCacheClients(uri string) (a, b *JWKClient) {
	global := GlobalCacher{kc: NewMemoryKeyCacher(time.Minute, -1, "kid"), mu: new(sync.RWMutex)}
	newClient := func() *JWKClient {
		return NewJWKClientWithCache(
			JWKClientOptions{
				JWKClientOptions: auth0.JWKClientOptions{URI: uri},
				UnknownKeysTTL:   "10s",
			},
			nil,
			&GMemoryKeyCacher{
				MemoryKeyCacher: NewMemoryKeyCacher(time.Minute, -1, "kid"),
				Global:          global,
				uri:             uri,
			},
		)
	}
	return newClient(), newClient()
}

// rotatingJWK serves the fixture set in name, which a test can change to rotate the keys,
// and counts the downloads.
type rotatingJWK struct {
	name      atomic.Value
	downloads uint32
}

func (r *rotatingJWK) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	jwkEndpointWithCounter(r.name.Load().(string), &r.downloads)(rw, req)
}

func newRotatingJWKServer(t *testing.T, name string) (*rotatingJWK, string) {
	jwk := &rotatingJWK{}
	jwk.name.Store(name)
	ts := httptest.NewServer(jwk)
	t.Cleanup(ts.Close)
	return jwk, ts.URL
}

func TestJWKClient_failedKeyCooldown(t *testing.T) {
	for _, tc := range []struct {
		name          string
		cooldown      string
		wantDownloads uint32
	}{
		{name: "with cooldown", cooldown: "10s", wantDownloads: 1},
		{name: "without cooldown", cooldown: "", wantDownloads: 20},
		{name: "cooldown below one second", cooldown: "500ms", wantDownloads: 20},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var downloads uint32
			ts := httptest.NewServer(jwkEndpointWithCounter("public", &downloads))
			defer ts.Close()

			client := NewJWKClientWithCache(
				JWKClientOptions{
					JWKClientOptions: auth0.JWKClientOptions{URI: ts.URL},
					UnknownKeysTTL:   tc.cooldown,
				},
				nil,
				NewMemoryKeyCacher(0, 0, "kid"),
			)

			// a different unknown key id on every lookup, as sent by an unauthenticated client
			for i := 0; i < 20; i++ {
				if _, err := client.GetKey(fmt.Sprintf("unknown-%d", i)); err != ErrNoKeyFound {
					t.Errorf("lookup #%d: have error %v, want %v", i, err, ErrNoKeyFound)
				}
			}
			if have := atomic.LoadUint32(&downloads); have != tc.wantDownloads {
				t.Errorf("have %d downloads, want %d", have, tc.wantDownloads)
			}
		})
	}
}
