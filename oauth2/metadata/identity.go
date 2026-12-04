package metadata

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"go.cbws.cloud/sdk/oauth2/refresh"
	"golang.org/x/oauth2"
)

var identityEndpoint = "http://169.254.169.254/cbws/core/identity"

// identityError explains a 404 from the identity endpoint, and returns any
// other error as it is.
//
// Unlike the token endpoint's, a 404 here has two causes the response does
// not tell apart: the machine has no service account attached, or its
// metadata service predates Metadata Service v2 and has no identity endpoint.
// So it is not reported as ErrNoServiceAccount, which would claim to know.
func identityError(err error) error {
	var response UnexpectedMetadataResponse
	if !errors.As(err, &response) || response.StatusCode != http.StatusNotFound {
		return err
	}

	return fmt.Errorf("the metadata service has no ID token for this machine: either the machine has no service account attached, or its metadata service does not serve ID tokens: %w", err)
}

// IDTokenOption configures what a metadata IDTokenSource asks the identity
// endpoint for.
type IDTokenOption func(url.Values)

// WithEmail requests ID tokens that carry the service account's email
// address in their email claim.
func WithEmail() IDTokenOption {
	return func(query url.Values) {
		query.Set("include_email", "true")
	}
}

// WithFullFormat requests full ID tokens, which carry the claims compute
// attests about the machine in the cbws claim. A full token identifies the
// machine as well as the service account. Every audience it is sent to learns
// the machine's project, name, ID, zone and creation time, and the ID and
// email address of the compute service agent that asked for the token.
func WithFullFormat() IDTokenOption {
	return func(query url.Values) {
		query.Set("format", "full")
	}
}

// IDTokenSource returns a source of OpenID Connect ID tokens for the service
// account attached to the machine, addressed to audience. The token is
// returned in AccessToken. Like TokenSource, it reuses its token and fetches
// the replacement in the background before it expires.
//
// A standard token identifies the service account, not the machine: anyone
// allowed to generate ID tokens for the account can get an equal one. To
// identify the machine, request a full token with WithFullFormat. Only
// Metadata Service v2 serves either.
func IDTokenSource(ctx context.Context, audience string, options ...IDTokenOption) oauth2.TokenSource {
	query := url.Values{"audience": {audience}}
	for _, option := range options {
		option(query)
	}

	return refresh.NewTokenSource(identitySource{
		ctx:      ctx,
		endpoint: identityEndpoint + "?" + query.Encode(),
		full:     query.Get("format") == "full",
	})
}

// identitySource is a source that always requests an ID token from the CBWS
// metadata identity endpoint.
type identitySource struct {
	ctx      context.Context
	endpoint string
	full     bool
}

// identityClaims are the claims identitySource reads from a token it did not
// verify.
type identityClaims struct {
	jwt.RegisteredClaims

	CBWS struct {
		Claims map[string]any `json:"claims"`
	} `json:"cbws"`
}

// Token reads the ID token, which the endpoint answers in plain text, and
// takes its expiry from the token's own exp claim. The claim is read without
// verifying the signature: the token came from the machine's own metadata
// server, and only its expiry is used here.
//
// A full token without attested claims is refused, since its caller relies on
// them. Whether the claims can be trusted is for the verifier to decide.
func (s identitySource) Token() (*oauth2.Token, error) {
	body, err := get(s.ctx, s.endpoint)
	if err != nil {
		return nil, identityError(err)
	}

	raw := strings.TrimSpace(body)
	if raw == "" {
		return nil, errors.New("the metadata identity response carries no ID token")
	}

	var claims identityClaims
	if _, _, err := jwt.NewParser().ParseUnverified(raw, &claims); err != nil {
		return nil, fmt.Errorf("could not read the metadata ID token: %w", err)
	}

	// A token without an expiry would be held forever, so one is refused.
	if claims.ExpiresAt == nil {
		return nil, errors.New("the metadata ID token carries no expiry")
	}

	if s.full && len(claims.CBWS.Claims) == 0 {
		return nil, errors.New("the metadata service answered a request for a full ID token with a token that carries no attested claims")
	}

	return &oauth2.Token{
		AccessToken: raw,
		TokenType:   "Bearer",
		Expiry:      claims.ExpiresAt.Time,
		ExpiresIn:   int64(time.Until(claims.ExpiresAt.Time).Seconds()),
	}, nil
}
