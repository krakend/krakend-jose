package jose

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/krakend/go-auth0/v2"
	"github.com/luraproject/lura/v2/config"
	"github.com/luraproject/lura/v2/logging"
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

func Test_memoryMissTracker(t *testing.T) {
	now := time.Now()
	uks := newMemoryMissTracker(time.Minute)
	uks.now = func() time.Time { return now }
	uks.lastSweep = now
	uks.keys = map[string]time.Time{
		"key1": now.Add(-time.Hour),
		"key2": now.Add(-2 * time.Minute),
		"key3": now.Add(-time.Second),
	}

	if uks.Exists("key1") {
		t.Error("key1 should not be present in the misses")
	}
	if _, ok := uks.keys["key1"]; ok {
		t.Error("the expired key1 was not removed")
	}
	if !uks.Exists("key3") {
		t.Error("key3 should be present in the misses")
	}

	// a miss added within the TTL of the last sweep keeps the expired key2
	uks.Add("key4")
	if len(uks.keys) != 3 {
		t.Errorf("have %d misses, want 3: %v", len(uks.keys), uks.keys)
	}

	// a miss added a TTL after the last sweep removes every expired one
	now = now.Add(time.Minute)
	uks.Add("key5")
	if _, ok := uks.keys["key2"]; ok {
		t.Error("the expired key2 was not removed")
	}
	if _, ok := uks.keys["key3"]; ok {
		t.Error("the expired key3 was not removed")
	}
	if !uks.Exists("key5") {
		t.Error("key5 should be present in the misses")
	}
}

func Test_memoryMissTracker_limits(t *testing.T) {
	now := time.Now()
	uks := newMemoryMissTracker(time.Minute)
	uks.now = func() time.Time { return now }

	long := strings.Repeat("k", maxMissKeyIDLength+1)
	uks.Add(long)
	if uks.Exists(long) {
		t.Errorf("a key id of %d bytes should not be remembered", len(long))
	}
	limit := long[:maxMissKeyIDLength]
	uks.Add(limit)
	if !uks.Exists(limit) {
		t.Errorf("a key id of %d bytes should be remembered", len(limit))
	}

	for i := len(uks.keys); i < maxMisses; i++ {
		uks.Add(strconv.Itoa(i))
	}
	uks.Add("full")
	if uks.Exists("full") {
		t.Error("a full tracker should not remember a new key id")
	}
	if len(uks.keys) != maxMisses {
		t.Errorf("have %d misses, want %d", len(uks.keys), maxMisses)
	}

	// the sweep a TTL later makes room again
	now = now.Add(time.Minute)
	uks.Add("full")
	if !uks.Exists("full") {
		t.Error("the tracker should remember a new key id after the sweep")
	}
	if len(uks.keys) != 1 {
		t.Errorf("have %d misses after the sweep, want 1", len(uks.keys))
	}
}

func TestJWKClient_failedKeyCooldown(t *testing.T) {
	for _, tc := range []struct {
		name          string
		cooldown      string
		sameKey       bool
		wantDownloads uint32
	}{
		{name: "same unknown key with cooldown", cooldown: "10s", sameKey: true, wantDownloads: 1},
		{name: "same unknown key without cooldown", cooldown: "", sameKey: true, wantDownloads: 20},
		{name: "same unknown key with cooldown below one second", cooldown: "500ms", sameKey: true, wantDownloads: 20},
		{name: "different unknown keys with cooldown", cooldown: "10s", wantDownloads: 20},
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

			for i := 0; i < 20; i++ {
				keyID := "unknown"
				if !tc.sameKey {
					keyID = fmt.Sprintf("unknown-%d", i)
				}
				if _, err := client.GetKey(keyID); err != ErrNoKeyFound {
					t.Errorf("lookup #%d: have error %v, want %v", i, err, ErrNoKeyFound)
				}
			}
			if have := atomic.LoadUint32(&downloads); have != tc.wantDownloads {
				t.Errorf("have %d downloads, want %d", have, tc.wantDownloads)
			}
		})
	}
}

// TestJWKClient_failedKeyCooldown_onlyHoldsTheMissedKey checks that the cooldown of an unknown
// key does not change the lookups of the other keys: a key published later is accepted, and a
// key removed from the set is rejected when the cache does not hold it.
func TestJWKClient_failedKeyCooldown_onlyHoldsTheMissedKey(t *testing.T) {
	for _, tc := range []struct {
		name     string
		maxAge   time.Duration
		keyID    string
		rotateTo string
		wantErr  error
	}{
		{name: "key published after an unknown key", maxAge: time.Minute, keyID: "p256", rotateTo: "public"},
		{name: "key removed after an unknown key, cache off", keyID: "sim1", rotateTo: "public", wantErr: ErrNoKeyFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			jwk, uri := newRotatingJWKServer(t, "symmetric")
			client := NewJWKClientWithCache(
				JWKClientOptions{
					JWKClientOptions: auth0.JWKClientOptions{URI: uri},
					UnknownKeysTTL:   "1h",
				},
				nil,
				NewMemoryKeyCacher(tc.maxAge, -1, "kid"),
			)

			if _, err := client.GetKey("sim1"); err != nil {
				t.Fatalf("unexpected error: %s", err)
			}
			if _, err := client.GetKey("bogus"); err != ErrNoKeyFound {
				t.Errorf("unknown key: have error %v, want %v", err, ErrNoKeyFound)
			}
			jwk.name.Store(tc.rotateTo)
			if _, err := client.GetKey(tc.keyID); err != tc.wantErr {
				t.Errorf("have error %v, want %v", err, tc.wantErr)
			}
		})
	}
}

// TestJWKClient_keyPublishedDuringDownload checks that a lookup that joins a download started
// before its key was published gets the key, with and without the unknown key cooldown.
func TestJWKClient_keyPublishedDuringDownload(t *testing.T) {
	for _, tc := range []struct {
		name     string
		cooldown string
		down     bool
	}{
		{name: "without cooldown"},
		{name: "with cooldown", cooldown: "1h"},
		{name: "provider back during a failed download, without cooldown", down: true},
		{name: "provider back during a failed download, with cooldown", cooldown: "1h", down: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var name atomic.Value
			name.Store("symmetric")
			var down, requests, downloads uint32
			if tc.down {
				down = 1
			}
			arrived := make(chan struct{})
			release := make(chan struct{})
			var first sync.Once
			ts := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
				atomic.AddUint32(&requests, 1)
				// the state of the provider is the one when the request arrives
				current, unavailable := name.Load().(string), atomic.LoadUint32(&down) != 0
				first.Do(func() {
					close(arrived)
					<-release
				})
				if unavailable {
					rw.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				jwkEndpointWithCounter(current, &downloads)(rw, req)
			}))
			defer ts.Close()

			client := NewJWKClientWithCache(
				JWKClientOptions{
					JWKClientOptions: auth0.JWKClientOptions{URI: ts.URL},
					UnknownKeysTTL:   tc.cooldown,
				},
				nil,
				NewMemoryKeyCacher(time.Minute, -1, "kid"),
			)

			unknown := make(chan error, 1)
			go func() {
				_, err := client.GetKey("bogus")
				unknown <- err
			}()
			<-arrived
			name.Store("public")
			atomic.StoreUint32(&down, 0)
			joined := make(chan error, 1)
			go func() {
				_, err := client.GetKey("p256")
				joined <- err
			}()
			// give the lookup time to join the download in flight
			time.Sleep(200 * time.Millisecond)
			close(release)

			if err := <-unknown; tc.down && err == nil {
				t.Error("unknown key: the failed download returned no error")
			} else if !tc.down && err != ErrNoKeyFound {
				t.Errorf("unknown key: have error %v, want %v", err, ErrNoKeyFound)
			}
			if err := <-joined; err != nil {
				t.Errorf("lookup that joined the download: have error %v, want nil", err)
			}
			if _, err := client.GetKey("p256"); err != nil {
				t.Errorf("next lookup: have error %v, want nil", err)
			}
			if have := atomic.LoadUint32(&requests); have != 2 {
				t.Errorf("have %d requests, want 2", have)
			}
		})
	}
}

// TestSecretProvider_warmUp checks that the cache warm-up of the first client for a JWK url
// does not hold the keys that a later lookup asks for.
func TestSecretProvider_warmUp(t *testing.T) {
	for _, tc := range []struct {
		name     string
		down     bool
		rotateTo string
		keyID    string
	}{
		{name: "provider down during the warm-up", down: true, rotateTo: "symmetric", keyID: "sim1"},
		{name: "key published after the warm-up", rotateTo: "public", keyID: "p256"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			jwk := &rotatingJWK{}
			jwk.name.Store("symmetric")
			if tc.down {
				atomic.StoreUint32(&jwk.down, 1)
			}
			ts := httptest.NewTLSServer(jwk)
			defer ts.Close()

			client, err := SecretProvider(SecretProviderConfig{
				URI:            ts.URL,
				AllowInsecure:  true,
				CacheEnabled:   true,
				UnknownKeysTTL: "1h",
			}, nil)
			if err != nil {
				t.Fatal(err)
			}
			waitForRequests(t, jwk, 1)

			atomic.StoreUint32(&jwk.down, 0)
			jwk.name.Store(tc.rotateTo)
			if _, err := client.GetKey(tc.keyID); err != nil {
				t.Errorf("unexpected error: %s", err)
			}
		})
	}
}

// waitForRequests waits until the JWK server has received n requests and the client that sent
// them has had the time to process the answer.
func waitForRequests(t *testing.T, jwk *rotatingJWK, n uint32) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for atomic.LoadUint32(&jwk.requests) < n {
		if time.Now().After(deadline) {
			t.Fatalf("the JWK server received %d requests, want %d", atomic.LoadUint32(&jwk.requests), n)
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
}

// TestJWKClient_sharedCache checks how two clients for the same JWK url, as two endpoints
// validating tokens from the same provider, share the global cache.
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
			if _, err := a.GetKey("unknown"); err != ErrNoKeyFound {
				t.Errorf("client a, lookup #%d: have error %v, want %v", i, err, ErrNoKeyFound)
			}
		}
		if have := atomic.LoadUint32(&jwk.downloads); have != 1 {
			t.Errorf("client a: have %d downloads, want 1", have)
		}
		if _, err := b.GetKey("unknown"); err != ErrNoKeyFound {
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

// rotatingJWK serves the fixture set in name, which a test can change to rotate the keys, or
// a 503 while down is not zero. It counts the requests and the downloads.
type rotatingJWK struct {
	name      atomic.Value
	down      uint32
	requests  uint32
	downloads uint32
}

func (r *rotatingJWK) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	atomic.AddUint32(&r.requests, 1)
	if atomic.LoadUint32(&r.down) != 0 {
		rw.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	jwkEndpointWithCounter(r.name.Load().(string), &r.downloads)(rw, req)
}

func newRotatingJWKServer(t *testing.T, name string) (*rotatingJWK, string) {
	jwk := &rotatingJWK{}
	jwk.name.Store(name)
	ts := httptest.NewServer(jwk)
	t.Cleanup(ts.Close)
	return jwk, ts.URL
}
