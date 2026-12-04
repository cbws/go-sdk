package idtoken

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// DefaultIssuer is the issuer of every CBWS ID token.
const DefaultIssuer = "https://accounts.cbws.cloud/"

const (
	// leeway is the clock skew allowed between the issuer and the verifier.
	leeway = 30 * time.Second

	// maxKeyAge is how long fetched signing keys are used before they are
	// fetched again, so that a key the issuer withdraws stops being accepted.
	maxKeyAge = time.Hour

	// minRefreshInterval limits how often the keys are fetched, so that tokens
	// naming unknown keys cannot make a verifier flood the issuer.
	minRefreshInterval = 30 * time.Second

	// minKeyBits is the smallest RSA key a token is accepted under.
	minKeyBits = 2048

	// maxResponseBytes bounds what is read from the issuer.
	maxResponseBytes = 1 << 20

	// fetchTimeout bounds a fetch of the keys, which every validation that
	// needs new keys waits for.
	fetchTimeout = 10 * time.Second
)

var (
	// ErrNotAttested reports a token that carries no claims attested by a
	// CBWS service, such as a standard token.
	ErrNotAttested = errors.New("idtoken: the token carries no attested claims")

	// ErrUntrustedAttester reports attested claims from a service the
	// verifier does not trust to make them.
	ErrUntrustedAttester = errors.New("idtoken: the claims are attested by a service that is not trusted")
)

// computeServices are the services that attest machine claims. Every compute
// deployment attests under one of them or under a name below it.
var computeServices = []string{"compute.cbws.cloud"}

// reservedSuffix is the suffix of the service names only CBWS can register,
// so that a name below a trusted CBWS name is CBWS's as well.
const reservedSuffix = ".cbws.cloud"

// ComputeServices returns the CBWS compute services, which Payload.Machine
// trusts when it is given no services. A verifier that trusts another
// service as well passes it together with these.
func ComputeServices() []string {
	return slices.Clone(computeServices)
}

// trusts reports whether service is one of trusted. A trusted name under
// reservedSuffix also covers the names below it, which only CBWS can
// register. Any other name is trusted exactly, since nothing keeps another
// party from registering a name below it.
func trusts(trusted []string, service string) bool {
	for _, name := range trusted {
		if service == name {
			return true
		}
		if strings.HasSuffix(name, reservedSuffix) && strings.HasSuffix(service, "."+name) {
			return true
		}
	}

	return false
}

// Payload is the content of a validated ID token.
type Payload struct {
	Issuer string
	// Audience is the audience the token was validated for. A token whose aud
	// claim lists more than one audience is valid for each of them.
	Audience string
	Subject  string
	// ID is the token's jti claim, unique to each token.
	ID        string
	IssuedAt  time.Time
	ExpiresAt time.Time

	// CBWS is the reserved cbws claim, or nil when the token has none.
	CBWS *CBWSClaims

	// Claims holds every claim of the token, including the ones above.
	Claims map[string]any
}

// CBWSClaims is the reserved cbws claim, which only CBWS sets.
type CBWSClaims struct {
	// Service is the service that attests Claims. IAM sets it from the
	// service's own identity, not from what the service asks for.
	Service string `json:"service"`

	// Claims are what Service attests. Their meaning is defined by Service,
	// so read them only after checking it.
	Claims map[string]any `json:"claims"`

	// Impersonation describes who asked for the token, when it was not the
	// service account itself.
	Impersonation *Impersonation `json:"impersonation"`
}

// Impersonation is the principal that asked for a token on behalf of the
// service account, and the service accounts delegated through, in order.
type Impersonation struct {
	Caller    *Principal `json:"caller"`
	Delegates []string   `json:"delegates"`
}

// Principal identifies a principal in a token.
type Principal struct {
	ID    string `json:"id"`
	Email string `json:"email"`
}

// MachineClaims are the facts compute attests about a machine in a full ID
// token.
//
// MachineID identifies a machine for its whole life and never another: a
// machine created again under the same name gets a new one. Every process on
// the machine can get a full token, so a verifier that lets a machine attest
// only once should record MachineID and refuse it the next time.
//
// Project, Machine and MachineID are always set. Compute leaves out what it
// does not know, so Zone may be empty and CreateTime zero.
type MachineClaims struct {
	// Service is the compute service that attested the claims.
	Service    string
	Project    string
	Machine    string
	MachineID  string
	Zone       string
	CreateTime time.Time
}

// Machine returns the claims compute attests about the machine in a full ID
// token. It returns ErrNotAttested for a token without attested claims, and
// ErrUntrustedAttester when the claims are attested by a service other than
// trustedServices, which are the CBWS compute services when none are given.
// A trusted CBWS service name also covers the names below it.
func (p *Payload) Machine(trustedServices ...string) (*MachineClaims, error) {
	if p.CBWS == nil || p.CBWS.Service == "" || len(p.CBWS.Claims) == 0 {
		return nil, ErrNotAttested
	}

	if len(trustedServices) == 0 {
		trustedServices = computeServices
	}
	if !trusts(trustedServices, p.CBWS.Service) {
		return nil, fmt.Errorf("%w: %q", ErrUntrustedAttester, p.CBWS.Service)
	}

	claims := p.CBWS.Claims
	machine := &MachineClaims{Service: p.CBWS.Service}

	for name, field := range map[string]*string{
		"project":    &machine.Project,
		"machine":    &machine.Machine,
		"machine_id": &machine.MachineID,
	} {
		value, err := stringClaim(claims, name)
		if err != nil {
			return nil, err
		}
		if value == "" {
			return nil, fmt.Errorf("idtoken: the attested claims have no %s", name)
		}
		*field = value
	}

	zone, err := stringClaim(claims, "zone")
	if err != nil {
		return nil, err
	}
	machine.Zone = zone

	createTime, err := stringClaim(claims, "create_time")
	if err != nil {
		return nil, err
	}
	if createTime != "" {
		machine.CreateTime, err = time.Parse(time.RFC3339, createTime)
		if err != nil {
			return nil, fmt.Errorf("idtoken: the attested create_time: %w", err)
		}
	}

	return machine, nil
}

// stringClaim returns the string claim name, or "" when claims has none.
func stringClaim(claims map[string]any, name string) (string, error) {
	value, ok := claims[name]
	if !ok {
		return "", nil
	}

	s, ok := value.(string)
	if !ok {
		return "", fmt.Errorf("idtoken: the attested %s is not a string", name)
	}

	return s, nil
}

// ValidatorOption configures NewValidator.
type ValidatorOption func(*Validator)

// WithIssuer validates tokens of another issuer than DefaultIssuer. Its
// signing keys are found through the issuer's OIDC discovery document.
//
// The issuer must be exactly what the discovery document and the tokens'
// iss claim say, including any trailing slash, and served over https.
func WithIssuer(issuer string) ValidatorOption {
	return func(v *Validator) {
		v.issuer = issuer
	}
}

// WithHTTPClient fetches the issuer's signing keys with client.
func WithHTTPClient(client *http.Client) ValidatorOption {
	return func(v *Validator) {
		v.client = client
	}
}

// Validator validates ID tokens against the signing keys its issuer
// publishes, which it caches. It is safe for concurrent use, and is meant to
// be built once and shared.
type Validator struct {
	issuer string
	client *http.Client
	now    func() time.Time

	keys atomic.Pointer[keySet]

	// refresh serialises fetches of the keys, and guards lastFetch.
	refresh   sync.Mutex
	lastFetch time.Time
}

// keySet is the issuer's signing keys by key ID, as fetched at fetched.
type keySet struct {
	keys    map[string]*rsa.PublicKey
	fetched time.Time
}

// NewValidator returns a Validator for DefaultIssuer, or for the issuer set
// with WithIssuer.
func NewValidator(opts ...ValidatorOption) *Validator {
	v := &Validator{
		issuer: DefaultIssuer,
		client: &http.Client{Timeout: fetchTimeout},
		now:    time.Now,
	}
	for _, opt := range opts {
		opt(v)
	}

	return v
}

var defaultValidator = NewValidator()

// Validate validates an ID token of DefaultIssuer addressed to audience, and
// returns its payload. It checks the signature, the issuer, the audience and
// the expiry. It does not decide whether the subject or any attested claims
// are to be trusted; see Payload.Machine.
func Validate(ctx context.Context, token, audience string) (*Payload, error) {
	return defaultValidator.Validate(ctx, token, audience)
}

// Validate validates an ID token addressed to audience, and returns its
// payload, like the package's Validate.
func (v *Validator) Validate(ctx context.Context, token, audience string) (*Payload, error) {
	if audience == "" {
		return nil, errors.New("idtoken: an audience is required")
	}

	claims := jwt.MapClaims{}
	parser := jwt.NewParser(
		jwt.WithValidMethods([]string{jwt.SigningMethodRS256.Alg()}),
		jwt.WithIssuer(v.issuer),
		jwt.WithAudience(audience),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
		jwt.WithLeeway(leeway),
		jwt.WithTimeFunc(v.now),
	)

	_, err := parser.ParseWithClaims(token, claims, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		if kid == "" {
			return nil, errors.New("the token names no signing key")
		}

		return v.key(ctx, kid)
	})
	if err != nil {
		return nil, fmt.Errorf("idtoken: %w", err)
	}

	return newPayload(claims, audience)
}

// newPayload reads the payload of a validated token. audience is the one the
// token was validated for, which is among its aud claim.
func newPayload(claims jwt.MapClaims, audience string) (*Payload, error) {
	data, err := json.Marshal(claims)
	if err != nil {
		return nil, fmt.Errorf("idtoken: %w", err)
	}

	var typed struct {
		jwt.RegisteredClaims

		CBWS *CBWSClaims `json:"cbws"`
	}
	if err := json.Unmarshal(data, &typed); err != nil {
		return nil, fmt.Errorf("idtoken: could not read the token's claims: %w", err)
	}

	payload := &Payload{
		Issuer:   typed.Issuer,
		Audience: audience,
		Subject:  typed.Subject,
		ID:       typed.ID,
		CBWS:     typed.CBWS,
		Claims:   claims,
	}
	if typed.IssuedAt != nil {
		payload.IssuedAt = typed.IssuedAt.Time
	}
	if typed.ExpiresAt != nil {
		payload.ExpiresAt = typed.ExpiresAt.Time
	}

	return payload, nil
}

// key returns the issuer's signing key kid, fetching the keys when they are
// stale or do not include it.
func (v *Validator) key(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	if key, ok := v.cachedKey(kid); ok {
		return key, nil
	}

	v.refresh.Lock()
	defer v.refresh.Unlock()

	// Another caller may have fetched the keys while this one waited.
	if key, ok := v.cachedKey(kid); ok {
		return key, nil
	}

	if v.now().Sub(v.lastFetch) < minRefreshInterval {
		return nil, fmt.Errorf("the issuer has no signing key %q", kid)
	}
	v.lastFetch = v.now()

	// The fetch serves every caller waiting on the keys, so it is not cut
	// short when the caller that started it goes away.
	fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), fetchTimeout)
	defer cancel()

	keys, err := v.fetchKeys(fetchCtx)
	if err != nil {
		return nil, fmt.Errorf("could not fetch the issuer's signing keys: %w", err)
	}
	v.keys.Store(&keySet{keys: keys, fetched: v.now()})

	key, ok := keys[kid]
	if !ok {
		return nil, fmt.Errorf("the issuer has no signing key %q", kid)
	}

	return key, nil
}

// cachedKey returns the signing key kid from keys that are not stale.
func (v *Validator) cachedKey(kid string) (*rsa.PublicKey, bool) {
	set := v.keys.Load()
	if set == nil || v.now().Sub(set.fetched) >= maxKeyAge {
		return nil, false
	}

	key, ok := set.keys[kid]

	return key, ok
}

// fetchKeys reads the issuer's signing keys through its OIDC discovery
// document. The document must name the validator's issuer, and must place the
// keys on the issuer's own origin, so that a document served from elsewhere
// cannot substitute keys of its own.
func (v *Validator) fetchKeys(ctx context.Context) (map[string]*rsa.PublicKey, error) {
	issuer, err := url.Parse(v.issuer)
	if err != nil {
		return nil, fmt.Errorf("the issuer: %w", err)
	}

	// Keys fetched in clear text could be replaced on the way, and with them
	// every claim a token makes.
	if issuer.Scheme != "https" && !isLoopback(issuer.Hostname()) {
		return nil, fmt.Errorf("the issuer %q is not served over https", v.issuer)
	}

	var discovery struct {
		Issuer  string `json:"issuer"`
		JWKSURI string `json:"jwks_uri"`
	}
	if err := v.getJSON(ctx, strings.TrimSuffix(v.issuer, "/")+"/.well-known/openid-configuration", &discovery); err != nil {
		return nil, err
	}
	if discovery.Issuer != v.issuer {
		return nil, fmt.Errorf("the discovery document names issuer %q, not %q", discovery.Issuer, v.issuer)
	}

	jwksURI, err := url.Parse(discovery.JWKSURI)
	if err != nil {
		return nil, fmt.Errorf("the discovery document's jwks_uri: %w", err)
	}
	if jwksURI.Scheme != issuer.Scheme || jwksURI.Host != issuer.Host {
		return nil, fmt.Errorf("the discovery document's jwks_uri %q is not on the issuer's origin", discovery.JWKSURI)
	}

	var jwks struct {
		Keys []struct {
			KeyID   string `json:"kid"`
			KeyType string `json:"kty"`
			Use     string `json:"use"`
			Alg     string `json:"alg"`
			N       string `json:"n"`
			E       string `json:"e"`
		} `json:"keys"`
	}
	if err := v.getJSON(ctx, jwksURI.String(), &jwks); err != nil {
		return nil, err
	}

	keys := make(map[string]*rsa.PublicKey, len(jwks.Keys))
	for _, k := range jwks.Keys {
		if k.KeyID == "" || k.KeyType != "RSA" || (k.Use != "" && k.Use != "sig") || (k.Alg != "" && k.Alg != jwt.SigningMethodRS256.Alg()) {
			continue
		}

		key, err := rsaKey(k.N, k.E)
		if err != nil {
			return nil, fmt.Errorf("signing key %q: %w", k.KeyID, err)
		}
		keys[k.KeyID] = key
	}

	return keys, nil
}

// isLoopback reports whether host is this machine, which an issuer in a test
// or a local development setup may serve on without TLS.
func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}

	ip := net.ParseIP(host)

	return ip != nil && ip.IsLoopback()
}

// rsaKey builds an RSA public key from the base64url modulus and exponent of
// a JWK.
func rsaKey(n, e string) (*rsa.PublicKey, error) {
	modulus, err := base64.RawURLEncoding.DecodeString(n)
	if err != nil {
		return nil, fmt.Errorf("the modulus: %w", err)
	}
	exponent, err := base64.RawURLEncoding.DecodeString(e)
	if err != nil {
		return nil, fmt.Errorf("the exponent: %w", err)
	}

	key := &rsa.PublicKey{N: new(big.Int).SetBytes(modulus)}
	if len(exponent) == 0 || len(exponent) > 4 {
		return nil, errors.New("the exponent is out of range")
	}
	key.E = int(new(big.Int).SetBytes(exponent).Int64())

	if key.N.BitLen() < minKeyBits {
		return nil, fmt.Errorf("the key has %d bits, fewer than %d", key.N.BitLen(), minKeyBits)
	}
	if key.E < 3 || key.E%2 == 0 {
		return nil, errors.New("the exponent is invalid")
	}

	return key, nil
}

// getJSON decodes the JSON answer to a GET of endpoint into target.
func (v *Validator) getJSON(ctx context.Context, endpoint string, target any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")

	resp, err := v.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s answered %s", endpoint, resp.Status)
	}

	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseBytes)).Decode(target); err != nil {
		return fmt.Errorf("could not read %s: %w", endpoint, err)
	}

	return nil
}
