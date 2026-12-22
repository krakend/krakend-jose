package jose

import (
	"net/http"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/krakend/go-auth0/v2"
)

// TokenIDGetter extracts the key id from a JSON web token, used to select the key that
// verifies its signature.
type TokenIDGetter interface {
	Get(*jwt.JSONWebToken) string
}

// TokenKeyIDGetterFunc is an adapter to use functions as TokenIDGetter.
type TokenKeyIDGetterFunc func(*jwt.JSONWebToken) string

// Get calls f(token)
func (f TokenKeyIDGetterFunc) Get(token *jwt.JSONWebToken) string {
	return f(token)
}

// DefaultTokenKeyIDGetter returns the kid header of the token.
func DefaultTokenKeyIDGetter(token *jwt.JSONWebToken) string {
	return token.Headers[0].KeyID
}

// X5TTokenKeyIDGetter returns the x5t header of the token, falling back to the kid
// header when it is missing.
func X5TTokenKeyIDGetter(token *jwt.JSONWebToken) string {
	x5t, ok := token.Headers[0].ExtraHeaders["x5t"].(string)
	if !ok {
		return token.Headers[0].KeyID
	}
	return x5t
}

// X5TS256TokenKeyIDGetter returns the x5t#S256 header of the token, falling back to the
// kid header when it is missing.
func X5TS256TokenKeyIDGetter(token *jwt.JSONWebToken) string {
	x5t, ok := token.Headers[0].ExtraHeaders["x5t#S256"].(string)
	if !ok {
		return token.Headers[0].KeyID
	}
	return x5t
}

// CompoundX5TTokenKeyIDGetter returns the concatenation of the kid and the x5t headers
// of the token.
func CompoundX5TTokenKeyIDGetter(token *jwt.JSONWebToken) string {
	return token.Headers[0].KeyID + X5TTokenKeyIDGetter(token)
}

// TokenIDGetterFactory returns the TokenIDGetter for the given key identify strategy:
// "kid", "x5t", "x5t#S256" or "kid_x5t". Unknown strategies fall back to "kid".
func TokenIDGetterFactory(keyIdentifyStrategy string) TokenIDGetter {
	supportedKeyIdentifyStrategy := map[string]TokenKeyIDGetterFunc{
		"kid":      DefaultTokenKeyIDGetter,
		"x5t":      X5TTokenKeyIDGetter,
		"x5t#S256": X5TS256TokenKeyIDGetter,
		"kid_x5t":  CompoundX5TTokenKeyIDGetter,
	}

	if tokenGetter, ok := supportedKeyIdentifyStrategy[keyIdentifyStrategy]; ok {
		return tokenGetter
	}
	return TokenKeyIDGetterFunc(DefaultTokenKeyIDGetter)
}

// JWKClientOptions extends the auth0.JWKClientOptions with the settings handled by
// JWKClient.
type JWKClientOptions struct {
	auth0.JWKClientOptions
	// KeyIdentifyStrategy selects how keys are matched with tokens (see TokenIDGetterFactory)
	KeyIdentifyStrategy string
	// UnknownKeysTTL is the duration during which a key id that was not found in the JWK,
	// or could not be looked up because the JWK download failed, is rejected without
	// contacting the provider again. Values below one second disable it. Ids longer than
	// maxMissKeyIDLength, and those missed while maxMisses ids are remembered, are not held.
	UnknownKeysTTL string
}

// JWKClient extends the auth0.JWKClient with configurable key identify strategies and
// a cooldown for unknown keys, so the JWK provider is not flooded with requests for keys
// it does not have.
type JWKClient struct {
	*auth0.JWKClient
	extractor     auth0.RequestTokenExtractor
	tokenIDGetter TokenIDGetter
	misses        missTracker
}

// NewJWKClientWithCache creates a new JWKClient instance from the provided options and custom extractor and keycacher.
// Passing nil to keyCacher will create a persistent key cacher.
// the extractor is also saved in the extended JWKClient. If options.UnknownKeysTTL is a
// valid duration of at least one second, the ids of the keys not found are remembered for
// that period and requests for them fail with ErrNoKeyFound without contacting the provider.
func NewJWKClientWithCache(options JWKClientOptions, extractor auth0.RequestTokenExtractor, keyCacher auth0.KeyCacher) *JWKClient {
	c := &JWKClient{
		JWKClient:     auth0.NewJWKClientWithCache(options.JWKClientOptions, extractor, keyCacher),
		extractor:     extractor,
		tokenIDGetter: TokenIDGetterFactory(options.KeyIdentifyStrategy),
		misses:        noTracker,
	}

	if ttl, err := time.ParseDuration(options.UnknownKeysTTL); err == nil && ttl >= time.Second {
		c.misses = newMemoryMissTracker(ttl)
	}

	return c
}

// GetSecret implements the GetSecret method of the SecretProvider interface.
func (j *JWKClient) GetSecret(r *http.Request) (interface{}, error) {
	token, err := j.extractor.Extract(r)
	if err != nil {
		return nil, err
	}
	return j.SecretFromToken(token)
}

// SecretFromToken returns the key that verifies the token, identified with the
// configured key identify strategy.
func (j *JWKClient) SecretFromToken(token *jwt.JSONWebToken) (interface{}, error) {
	if len(token.Headers) < 1 {
		return nil, auth0.ErrNoJWTHeaders
	}
	keyID := j.tokenIDGetter.Get(token)
	return j.GetKey(keyID)
}

// GetKey wraps the internal key getter so it can manage the misses and avoid smashing the JWK
// provider looking for unknown keys
func (j *JWKClient) GetKey(keyID string) (jose.JSONWebKey, error) {
	if j.misses.Exists(keyID) {
		return jose.JSONWebKey{}, ErrNoKeyFound
	}

	k, err := j.JWKClient.GetKey(keyID)
	if err != nil {
		j.misses.Add(keyID)
	}
	return k, err
}

// missTracker is an interface defining the required signatures for tracking
// keys missing from the received jwk
type missTracker interface {
	Exists(string) bool
	Add(string)
}

// noopMissTracker is a missTracker that does nothing and always allows the client
// to contact the jwk provider
type noopMissTracker struct{}

func (noopMissTracker) Exists(_ string) bool { return false }
func (noopMissTracker) Add(_ string)         {}

var noTracker = noopMissTracker{}

const (
	// maxMisses is the most key ids a memoryMissTracker remembers. Once it is full, the ids
	// missed are not remembered until a sweep removes the expired ones, so their lookups
	// download the set, sharing the download in flight.
	maxMisses = 10000
	// maxMissKeyIDLength is the longest key id, in bytes, a memoryMissTracker remembers, so
	// long ids cannot fill the memory. Longer ids are looked up as if they were not missed.
	maxMissKeyIDLength = 256
)

// memoryMissTracker is a missTracker that remembers the keys missed in the last TTL period,
// with the time each one was added. The expired entries are removed when they are looked up
// and, at most once per TTL period, all at once when a new miss is added, so the map does not
// grow with key ids that are never requested again. It remembers up to maxMisses ids of up
// to maxMissKeyIDLength bytes.
type memoryMissTracker struct {
	mu        sync.Mutex
	keys      map[string]time.Time
	ttl       time.Duration
	lastSweep time.Time
	now       func() time.Time
}

func newMemoryMissTracker(ttl time.Duration) *memoryMissTracker {
	return &memoryMissTracker{
		keys: map[string]time.Time{},
		ttl:  ttl,
		now:  time.Now,
	}
}

// Exists returns true if the key was missed less than TTL ago. An expired entry is removed, so
// the client can try to fetch the key again.
func (u *memoryMissTracker) Exists(key string) bool {
	u.mu.Lock()
	defer u.mu.Unlock()

	added, ok := u.keys[key]
	if !ok {
		return false
	}
	if u.now().Sub(added) >= u.ttl {
		delete(u.keys, key)
		return false
	}
	return true
}

// Add stores the key with the current time, unless it is longer than maxMissKeyIDLength or
// the tracker is full.
func (u *memoryMissTracker) Add(key string) {
	if len(key) > maxMissKeyIDLength {
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()

	now := u.now()
	if now.Sub(u.lastSweep) >= u.ttl {
		for k, added := range u.keys {
			if now.Sub(added) >= u.ttl {
				delete(u.keys, k)
			}
		}
		u.lastSweep = now
	}
	if len(u.keys) >= maxMisses {
		return
	}
	u.keys[key] = now
}
