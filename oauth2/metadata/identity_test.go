package metadata

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// serveIdentity stands in for the identity endpoint, answering status and
// body and recording the query of the last request.
func serveIdentity(t *testing.T, status int, body string) func() url.Values {
	t.Helper()

	queries := make(chan url.Values, 16)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		queries <- r.URL.Query()
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(server.Close)

	original := identityEndpoint
	identityEndpoint = server.URL
	t.Cleanup(func() { identityEndpoint = original })

	return func() url.Values {
		select {
		case query := <-queries:
			return query
		default:
			return nil
		}
	}
}

func unsignedToken(t *testing.T, claims jwt.Claims) string {
	t.Helper()

	token, err := jwt.NewWithClaims(jwt.SigningMethodNone, claims).SignedString(jwt.UnsafeAllowNoneSignatureType)
	require.NoError(t, err)

	return token
}

func TestIDTokenSource(t *testing.T) {
	expiry := time.Now().Add(time.Hour).Truncate(time.Second)
	raw := unsignedToken(t, jwt.RegisteredClaims{ExpiresAt: jwt.NewNumericDate(expiry)})
	query := serveIdentity(t, http.StatusOK, raw+"\n")

	token, err := IDTokenSource(context.Background(), "https://verifier.example").Token()
	require.NoError(t, err)

	assert.Equal(t, raw, token.AccessToken)
	assert.Equal(t, "Bearer", token.TokenType)
	assert.True(t, token.Expiry.Equal(expiry), "expiry %s, want the token's exp claim", token.Expiry)
	assert.Equal(t, url.Values{"audience": {"https://verifier.example"}}, query())
}

func TestIDTokenSourceWithEmail(t *testing.T) {
	raw := unsignedToken(t, jwt.RegisteredClaims{ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour))})
	query := serveIdentity(t, http.StatusOK, raw)

	_, err := IDTokenSource(context.Background(), "aud", WithEmail()).Token()
	require.NoError(t, err)

	assert.Equal(t, "true", query().Get("include_email"))
}

type fullClaims struct {
	jwt.RegisteredClaims

	CBWS map[string]any `json:"cbws,omitempty"`
}

func TestIDTokenSourceWithFullFormat(t *testing.T) {
	raw := unsignedToken(t, fullClaims{
		RegisteredClaims: jwt.RegisteredClaims{ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour))},
		CBWS: map[string]any{
			"service": "compute.cbws.cloud",
			"claims":  map[string]any{"machine_id": "machine-id-1"},
		},
	})
	query := serveIdentity(t, http.StatusOK, raw)

	token, err := IDTokenSource(context.Background(), "aud", WithFullFormat()).Token()
	require.NoError(t, err)

	assert.Equal(t, raw, token.AccessToken)
	assert.Equal(t, "full", query().Get("format"))
}

// A caller that asked for a full token relies on its claims, so a standard
// token is not passed off as one.
func TestIDTokenSourceWithFullFormatRefusesAStandardToken(t *testing.T) {
	serveIdentity(t, http.StatusOK, unsignedToken(t, jwt.RegisteredClaims{ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour))}))

	_, err := IDTokenSource(context.Background(), "aud", WithFullFormat()).Token()

	require.ErrorContains(t, err, "no attested claims")
}

func TestIDTokenSourceRefusesAnUnusableAnswer(t *testing.T) {
	for name, body := range map[string]string{
		"empty":          "",
		"not a JWT":      "not-a-jwt",
		"without an exp": unsignedToken(t, jwt.RegisteredClaims{Subject: "sa"}),
	} {
		t.Run(name, func(t *testing.T) {
			serveIdentity(t, http.StatusOK, body)

			_, err := IDTokenSource(context.Background(), "aud").Token()
			require.Error(t, err)
		})
	}
}

// A 404 may also come from a metadata service without the identity endpoint,
// so it is not claimed to be a missing service account.
func TestIDTokenSourceExplainsANotFound(t *testing.T) {
	serveIdentity(t, http.StatusNotFound, "404 page not found")

	_, err := IDTokenSource(context.Background(), "aud").Token()

	var response UnexpectedMetadataResponse
	require.True(t, errors.As(err, &response), "error %v", err)
	assert.Equal(t, http.StatusNotFound, response.StatusCode)
	assert.False(t, errors.Is(err, ErrNoServiceAccount), "error %v", err)
	assert.Contains(t, err.Error(), "does not serve ID tokens")
}
