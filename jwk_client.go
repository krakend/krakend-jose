package jose

import (
	"net/http"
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
	// UnknownKeysTTL is the cooldown after a lookup fails because the key is not in the JWK
	// or the JWK cannot be downloaded: during it, the keys missing from the cache are looked
	// up in the last downloaded JWK without contacting the provider. Values below one second
	// disable it.
	UnknownKeysTTL string
}

// JWKClient extends the auth0.JWKClient with configurable key identify strategies and
// a cooldown for unknown keys, so the JWK provider is not flooded with requests for keys
// it does not have.
type JWKClient struct {
	*auth0.JWKClient
	extractor     auth0.RequestTokenExtractor
	tokenIDGetter TokenIDGetter
}

// NewJWKClientWithCache creates a new JWKClient instance from the provided options and custom extractor and keycacher.
// Passing nil to keyCacher will create a persistent key cacher.
// the extractor is also saved in the extended JWKClient. If options.UnknownKeysTTL is a
// valid duration of at least one second, it is the cooldown of
// auth0.NewJWKClientWithCacheAndCooldown, so lookups of unknown keys during that period
// fail without contacting the provider, whatever key id they ask for.
func NewJWKClientWithCache(options JWKClientOptions, extractor auth0.RequestTokenExtractor, keyCacher auth0.KeyCacher) *JWKClient {
	var cooldown time.Duration
	if ttl, err := time.ParseDuration(options.UnknownKeysTTL); err == nil && ttl >= time.Second {
		cooldown = ttl
	}

	return &JWKClient{
		JWKClient:     auth0.NewJWKClientWithCacheAndCooldown(options.JWKClientOptions, extractor, keyCacher, cooldown),
		extractor:     extractor,
		tokenIDGetter: TokenIDGetterFactory(options.KeyIdentifyStrategy),
	}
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

// GetKey returns the key with the given id. See auth0.JWKClient.GetKey for the cache, the
// shared downloads and the failed key cooldown.
func (j *JWKClient) GetKey(keyID string) (jose.JSONWebKey, error) {
	return j.JWKClient.GetKey(keyID)
}
