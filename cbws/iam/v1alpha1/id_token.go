package v1alpha1

import (
	"context"
	"fmt"

	"go.cbws.cloud/api/iam/v1alpha1"

	"golang.org/x/oauth2"
)

// GenerateIdToken mints an OpenID Connect ID token for serviceAccount, a
// resource name as ServiceAccountName returns it, addressed to audience. The
// token proves the account's identity to whoever verifies it for that
// audience; it does not authorize calls to CBWS APIs.
//
// A service account may mint ID tokens for itself without any grant. Any
// other caller needs permission to generate ID tokens for the account.
//
// The token is returned in AccessToken, the field golang.org/x/oauth2 sends
// as the bearer token, so that it can be presented the same way.
func (c *Client) GenerateIdToken(ctx context.Context, serviceAccount, audience string, opts ...IdTokenOption) (*oauth2.Token, error) {
	r := &v1alpha1.GenerateIdTokenRequest{
		Name:     serviceAccount,
		Audience: audience,
	}
	for _, opt := range opts {
		opt.Apply(r)
	}

	response, err := c.client.GenerateIdToken(ctx, r)
	if err != nil {
		return nil, err
	}

	// Refused for the same reason as an access token without an expiry.
	if response.GetToken() == "" || response.GetExpireTime() == nil {
		return nil, fmt.Errorf("IAM returned no ID token or no expiry for %s", serviceAccount)
	}

	return &oauth2.Token{
		AccessToken: response.GetToken(),
		TokenType:   "Bearer",
		Expiry:      response.GetExpireTime().AsTime(),
	}, nil
}

// IdTokenOption configures a GenerateIdToken request.
type IdTokenOption interface {
	Apply(request *v1alpha1.GenerateIdTokenRequest)
}

// WithEmail asks for an ID token that carries the service account's email
// address in its email claim, with email_verified set.
func WithEmail() IdTokenOption {
	return withEmail{}
}

type withEmail struct{}

func (withEmail) Apply(r *v1alpha1.GenerateIdTokenRequest) {
	r.IncludeEmail = true
}
