package idtoken

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// issuer stands in for accounts, publishing a discovery document and the
// public halves of its keys.
type issuer struct {
	server *httptest.Server
	keys   map[string]*rsa.PrivateKey

	// discoveryIssuer and jwksURI override what the discovery document says.
	discoveryIssuer string
	jwksURI         string

	// extraKeys are published beside the issuer's own keys.
	extraKeys []map[string]string

	jwksFetches atomic.Int32
}

func newIssuer(t *testing.T) *issuer {
	t.Helper()

	i := &issuer{keys: map[string]*rsa.PrivateKey{}}
	i.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			doc := map[string]string{"issuer": i.url(), "jwks_uri": i.server.URL + "/.well-known/jwks.json"}
			if i.discoveryIssuer != "" {
				doc["issuer"] = i.discoveryIssuer
			}
			if i.jwksURI != "" {
				doc["jwks_uri"] = i.jwksURI
			}
			_ = json.NewEncoder(w).Encode(doc)

		case "/.well-known/jwks.json":
			i.jwksFetches.Add(1)

			var keys []map[string]string
			for kid, key := range i.keys {
				keys = append(keys, map[string]string{
					"kid": kid,
					"kty": "RSA",
					"alg": "RS256",
					"use": "sig",
					"n":   base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
					"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
				})
			}
			keys = append(keys, i.extraKeys...)
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": keys})

		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(i.server.Close)

	i.addKey(t, "public:key-1")

	return i
}

func (i *issuer) url() string {
	return i.server.URL + "/"
}

func (i *issuer) addKey(t *testing.T, kid string) {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	i.keys[kid] = key
}

func (i *issuer) validator(now func() time.Time) *Validator {
	v := NewValidator(WithIssuer(i.url()), WithHTTPClient(i.server.Client()))
	if now != nil {
		v.now = now
	}

	return v
}

// sign signs claims with the issuer's key kid, filling in the registered
// claims a valid token carries unless claims sets them.
func (i *issuer) sign(t *testing.T, kid string, claims jwt.MapClaims) string {
	t.Helper()

	full := jwt.MapClaims{
		"iss": i.url(),
		"aud": "e2e-test",
		"sub": "client-1",
		"jti": "token-1",
		"iat": time.Now().Unix(),
		"exp": time.Now().Add(5 * time.Minute).Unix(),
	}
	for name, value := range claims {
		full[name] = value
	}

	token := jwt.NewWithClaims(jwt.SigningMethodRS256, full)
	token.Header["kid"] = kid
	signed, err := token.SignedString(i.keys[kid])
	require.NoError(t, err)

	return signed
}

// machineClaim is the cbws claim compute has IAM set in a full token.
func machineClaim(service string) map[string]any {
	return map[string]any{
		"service": service,
		"claims": map[string]any{
			"create_time": "2026-11-20T21:36:57Z",
			"machine":     "projects/project-1/machines/machine-1",
			"machine_id":  "machine-id-1",
			"project":     "projects/project-1",
			"zone":        "nl-ein-2",
		},
		"impersonation": map[string]any{
			"caller": map[string]any{
				"email": "service-project-1@compute.agent.cbws.cloud",
				"id":    "agent-1",
			},
		},
	}
}

func TestValidateFullToken(t *testing.T) {
	i := newIssuer(t)
	token := i.sign(t, "public:key-1", jwt.MapClaims{"cbws": machineClaim("compute.cbws.cloud")})

	payload, err := i.validator(nil).Validate(context.Background(), token, "e2e-test")
	require.NoError(t, err)

	assert.Equal(t, i.url(), payload.Issuer)
	assert.Equal(t, "e2e-test", payload.Audience)
	assert.Equal(t, "client-1", payload.Subject)
	assert.Equal(t, "token-1", payload.ID)
	require.NotNil(t, payload.CBWS)
	assert.Equal(t, "compute.cbws.cloud", payload.CBWS.Service)
	require.NotNil(t, payload.CBWS.Impersonation)
	assert.Equal(t, "agent-1", payload.CBWS.Impersonation.Caller.ID)
	assert.Contains(t, payload.Claims, "cbws")

	machine, err := payload.Machine()
	require.NoError(t, err)

	assert.Equal(t, &MachineClaims{
		Service:    "compute.cbws.cloud",
		Project:    "projects/project-1",
		Machine:    "projects/project-1/machines/machine-1",
		MachineID:  "machine-id-1",
		Zone:       "nl-ein-2",
		CreateTime: time.Date(2026, 11, 20, 21, 36, 57, 0, time.UTC),
	}, machine)
}

func TestValidateStandardToken(t *testing.T) {
	i := newIssuer(t)

	payload, err := i.validator(nil).Validate(context.Background(), i.sign(t, "public:key-1", nil), "e2e-test")
	require.NoError(t, err)

	assert.Nil(t, payload.CBWS)

	_, err = payload.Machine()
	assert.ErrorIs(t, err, ErrNotAttested)
}

func TestValidateRefusesAnInvalidToken(t *testing.T) {
	i := newIssuer(t)
	other := newIssuer(t)

	unsigned, err := jwt.NewWithClaims(jwt.SigningMethodNone, jwt.MapClaims{
		"iss": i.url(), "aud": "e2e-test", "exp": time.Now().Add(time.Minute).Unix(),
	}).SignedString(jwt.UnsafeAllowNoneSignatureType)
	require.NoError(t, err)

	noKid := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"iss": i.url(), "aud": "e2e-test", "exp": time.Now().Add(time.Minute).Unix(),
	})
	withoutKid, err := noKid.SignedString(i.keys["public:key-1"])
	require.NoError(t, err)

	for name, token := range map[string]string{
		"another audience":        i.sign(t, "public:key-1", jwt.MapClaims{"aud": "someone-else"}),
		"another issuer":          i.sign(t, "public:key-1", jwt.MapClaims{"iss": "https://accounts.example/"}),
		"expired":                 i.sign(t, "public:key-1", jwt.MapClaims{"exp": time.Now().Add(-time.Minute).Unix()}),
		"without an expiry":       i.sign(t, "public:key-1", jwt.MapClaims{"exp": nil}),
		"issued in the future":    i.sign(t, "public:key-1", jwt.MapClaims{"iat": time.Now().Add(time.Hour).Unix()}),
		"unsigned":                unsigned,
		"without a key ID":        withoutKid,
		"signed by another key":   other.sign(t, "public:key-1", jwt.MapClaims{"iss": i.url()}),
		"not a JWT":               "not-a-jwt",
		"signed by an unknown ID": signWithKey(t, other.keys["public:key-1"], "public:unknown", i.url()),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := i.validator(nil).Validate(context.Background(), token, "e2e-test")
			require.Error(t, err)
		})
	}
}

func signWithKey(t *testing.T, key *rsa.PrivateKey, kid, iss string) string {
	t.Helper()

	token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"iss": iss, "aud": "e2e-test", "exp": time.Now().Add(time.Minute).Unix(),
	})
	token.Header["kid"] = kid
	signed, err := token.SignedString(key)
	require.NoError(t, err)

	return signed
}

func TestValidateRequiresAnAudience(t *testing.T) {
	i := newIssuer(t)

	_, err := i.validator(nil).Validate(context.Background(), i.sign(t, "public:key-1", nil), "")
	require.Error(t, err)
}

// A key the issuer rotates in is found by fetching the keys again, but
// unknown key IDs cannot make the validator fetch them on every token.
func TestValidateFetchesRotatedKeysAtMostOncePerInterval(t *testing.T) {
	i := newIssuer(t)
	now := time.Now()
	v := i.validator(func() time.Time { return now })

	_, err := v.Validate(context.Background(), i.sign(t, "public:key-1", nil), "e2e-test")
	require.NoError(t, err)
	require.EqualValues(t, 1, i.jwksFetches.Load())

	i.addKey(t, "public:key-2")
	rotated := i.sign(t, "public:key-2", nil)

	_, err = v.Validate(context.Background(), rotated, "e2e-test")
	require.Error(t, err, "the keys were fetched too recently to fetch them again")
	assert.EqualValues(t, 1, i.jwksFetches.Load())

	now = now.Add(minRefreshInterval)

	_, err = v.Validate(context.Background(), rotated, "e2e-test")
	require.NoError(t, err)
	assert.EqualValues(t, 2, i.jwksFetches.Load())
}

// Keys are fetched again once they are old, so that a key the issuer
// withdraws stops being accepted.
func TestValidateFetchesOldKeysAgain(t *testing.T) {
	i := newIssuer(t)
	now := time.Now()
	v := i.validator(func() time.Time { return now })
	token := i.sign(t, "public:key-1", nil)

	_, err := v.Validate(context.Background(), token, "e2e-test")
	require.NoError(t, err)

	delete(i.keys, "public:key-1")
	now = now.Add(maxKeyAge)

	_, err = v.Validate(context.Background(), token, "e2e-test")
	require.Error(t, err, "a withdrawn key is no longer accepted")
	assert.EqualValues(t, 2, i.jwksFetches.Load())
}

// Keys a token must not be accepted under are left out of the key set, and
// do not keep the issuer's other keys from being used.
func TestValidateSkipsUnusableKeys(t *testing.T) {
	weak, err := rsa.GenerateKey(rand.Reader, 1024)
	require.NoError(t, err)
	n := base64.RawURLEncoding.EncodeToString(weak.N.Bytes())

	for name, key := range map[string]map[string]string{
		"another key type":  {"kid": "public:key-1", "kty": "EC", "crv": "P-256", "x": "AA", "y": "AA"},
		"for encryption":    {"kid": "public:key-1", "kty": "RSA", "use": "enc", "n": n, "e": "AQAB"},
		"another algorithm": {"kid": "public:key-1", "kty": "RSA", "alg": "RS512", "n": n, "e": "AQAB"},
	} {
		t.Run(name, func(t *testing.T) {
			i := newIssuer(t)
			signed := i.sign(t, "public:key-1", nil)
			delete(i.keys, "public:key-1")
			i.extraKeys = []map[string]string{key}

			_, err := i.validator(nil).Validate(context.Background(), signed, "e2e-test")
			require.ErrorContains(t, err, "no signing key")
		})
	}
}

func TestRSAKeyRefusesAWeakKey(t *testing.T) {
	weak, err := rsa.GenerateKey(rand.Reader, 1024)
	require.NoError(t, err)
	strong, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	encode := base64.RawURLEncoding.EncodeToString

	for name, key := range map[string][2]string{
		"short modulus":      {encode(weak.N.Bytes()), "AQAB"},
		"even exponent":      {encode(strong.N.Bytes()), encode([]byte{0x01, 0x00, 0x00})},
		"exponent of one":    {encode(strong.N.Bytes()), encode([]byte{0x01})},
		"empty exponent":     {encode(strong.N.Bytes()), ""},
		"oversized exponent": {encode(strong.N.Bytes()), encode([]byte{1, 0, 0, 0, 1})},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := rsaKey(key[0], key[1])
			require.Error(t, err)
		})
	}

	_, err = rsaKey(encode(strong.N.Bytes()), "AQAB")
	require.NoError(t, err)
}

func TestComputeServicesIsACopy(t *testing.T) {
	ComputeServices()[0] = "attacker.example"

	assert.Equal(t, "compute.cbws.cloud", ComputeServices()[0])
}

func TestValidateRefusesAnUntrustworthyDiscoveryDocument(t *testing.T) {
	for name, configure := range map[string]func(*issuer){
		"another issuer":           func(i *issuer) { i.discoveryIssuer = "https://accounts.example/" },
		"keys on another origin":   func(i *issuer) { i.jwksURI = "https://keys.example/.well-known/jwks.json" },
		"keys on another scheme":   func(i *issuer) { i.jwksURI = "https" + i.server.URL[len("http"):] + "/.well-known/jwks.json" },
		"jwks_uri is not a URL":    func(i *issuer) { i.jwksURI = "://" },
		"jwks_uri names no origin": func(i *issuer) { i.jwksURI = "/.well-known/jwks.json" },
	} {
		t.Run(name, func(t *testing.T) {
			i := newIssuer(t)
			configure(i)

			_, err := i.validator(nil).Validate(context.Background(), i.sign(t, "public:key-1", nil), "e2e-test")
			require.Error(t, err)
			assert.Zero(t, i.jwksFetches.Load())
		})
	}
}

// Keys fetched in clear text could be replaced on the way, so only an issuer
// on this machine may be served without TLS.
func TestValidateRefusesAnIssuerWithoutTLS(t *testing.T) {
	key := newIssuer(t).keys["public:key-1"]
	v := NewValidator(WithIssuer("http://accounts.example/"))

	_, err := v.Validate(context.Background(), signWithKey(t, key, "public:key-1", "http://accounts.example/"), "e2e-test")
	require.ErrorContains(t, err, "not served over https")
}

// The fetch serves every caller waiting on the keys, so a caller that gives up
// does not leave the others without them.
func TestValidateFetchesKeysPastACancelledCaller(t *testing.T) {
	i := newIssuer(t)
	v := i.validator(nil)
	token := i.sign(t, "public:key-1", nil)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := v.Validate(ctx, token, "e2e-test")
	require.NoError(t, err)
	assert.EqualValues(t, 1, i.jwksFetches.Load())
}

func TestMachineRefusesAnUntrustedAttester(t *testing.T) {
	cbws := machineClaim("logging.cbws.cloud")
	payload := &Payload{CBWS: &CBWSClaims{Service: cbws["service"].(string), Claims: cbws["claims"].(map[string]any)}}

	_, err := payload.Machine()
	require.ErrorIs(t, err, ErrUntrustedAttester)

	_, err = payload.Machine("logging.cbws.cloud")
	require.NoError(t, err, "a verifier may name the services it trusts")
}

// Every compute deployment attests under a name below compute's, which only
// CBWS can register.
func TestMachineTrustsEveryComputeDeployment(t *testing.T) {
	cbws := machineClaim("zone-2.compute.cbws.cloud")
	payload := &Payload{CBWS: &CBWSClaims{Service: cbws["service"].(string), Claims: cbws["claims"].(map[string]any)}}

	machine, err := payload.Machine()
	require.NoError(t, err)
	assert.Equal(t, "zone-2.compute.cbws.cloud", machine.Service)
}

func TestMachineTrustsOnlyNamesBelowATrustedName(t *testing.T) {
	for name, tc := range map[string]struct {
		trusted []string
		service string
	}{
		"a name that only ends like compute's": {nil, "evilcompute.cbws.cloud"},
		"compute's name under another suffix":  {nil, "compute.cbws.cloud.example"},
		"below a name outside CBWS":            {[]string{"verifier.example"}, "attester.verifier.example"},
	} {
		t.Run(name, func(t *testing.T) {
			payload := &Payload{CBWS: &CBWSClaims{Service: tc.service, Claims: machineClaim(tc.service)["claims"].(map[string]any)}}

			_, err := payload.Machine(tc.trusted...)
			require.ErrorIs(t, err, ErrUntrustedAttester)
		})
	}
}

func TestMachineRefusesIncompleteClaims(t *testing.T) {
	for name, change := range map[string]func(map[string]any){
		"without a machine_id":      func(c map[string]any) { delete(c, "machine_id") },
		"with an empty project":     func(c map[string]any) { c["project"] = "" },
		"with a non-string zone":    func(c map[string]any) { c["zone"] = 2 },
		"with a bad create_time":    func(c map[string]any) { c["create_time"] = "yesterday" },
		"with a non-string machine": func(c map[string]any) { c["machine"] = []any{"a"} },
	} {
		t.Run(name, func(t *testing.T) {
			claims := machineClaim("compute.cbws.cloud")["claims"].(map[string]any)
			change(claims)
			payload := &Payload{CBWS: &CBWSClaims{Service: "compute.cbws.cloud", Claims: claims}}

			_, err := payload.Machine()
			require.Error(t, err)
		})
	}
}
