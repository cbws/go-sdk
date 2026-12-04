package v1alpha1

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.cbws.cloud/api/iam/v1alpha1"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type fakeIdTokenIAM struct {
	v1alpha1.UnimplementedIAMServiceServer

	idToken func(*v1alpha1.GenerateIdTokenRequest) (*v1alpha1.GenerateIdTokenResponse, error)
}

func (f *fakeIdTokenIAM) GenerateIdToken(_ context.Context, r *v1alpha1.GenerateIdTokenRequest) (*v1alpha1.GenerateIdTokenResponse, error) {
	return f.idToken(r)
}

func TestGenerateIdToken(t *testing.T) {
	expiry := time.Date(2026, 11, 17, 13, 0, 0, 0, time.UTC)

	var received *v1alpha1.GenerateIdTokenRequest
	client := newTestClient(t, &fakeIdTokenIAM{
		idToken: func(r *v1alpha1.GenerateIdTokenRequest) (*v1alpha1.GenerateIdTokenResponse, error) {
			received = r

			return &v1alpha1.GenerateIdTokenResponse{
				Token:      "id-1",
				ExpireTime: timestamppb.New(expiry),
			}, nil
		},
	})

	token, err := client.GenerateIdToken(context.Background(), serviceAccount, "https://verifier.example")
	require.NoError(t, err)

	assert.Equal(t, "id-1", token.AccessToken)
	assert.Equal(t, "Bearer", token.TokenType)
	assert.True(t, token.Expiry.Equal(expiry), "expiry %s", token.Expiry)

	assert.Equal(t, serviceAccount, received.GetName())
	assert.Equal(t, "https://verifier.example", received.GetAudience())
	assert.False(t, received.GetIncludeEmail(), "without WithEmail the token carries no email")
}

func TestGenerateIdTokenWithEmail(t *testing.T) {
	var received *v1alpha1.GenerateIdTokenRequest
	client := newTestClient(t, &fakeIdTokenIAM{
		idToken: func(r *v1alpha1.GenerateIdTokenRequest) (*v1alpha1.GenerateIdTokenResponse, error) {
			received = r

			return &v1alpha1.GenerateIdTokenResponse{Token: "id-1", ExpireTime: timestamppb.Now()}, nil
		},
	})

	_, err := client.GenerateIdToken(context.Background(), serviceAccount, "aud", WithEmail())
	require.NoError(t, err)

	assert.True(t, received.GetIncludeEmail())
}

func TestGenerateIdTokenRefusesATokenWithoutExpiry(t *testing.T) {
	client := newTestClient(t, &fakeIdTokenIAM{
		idToken: func(*v1alpha1.GenerateIdTokenRequest) (*v1alpha1.GenerateIdTokenResponse, error) {
			return &v1alpha1.GenerateIdTokenResponse{Token: "id-1"}, nil
		},
	})

	_, err := client.GenerateIdToken(context.Background(), serviceAccount, "aud")
	require.Error(t, err)
}

func TestGenerateIdTokenPassesTheStatusOn(t *testing.T) {
	client := newTestClient(t, &fakeIdTokenIAM{
		idToken: func(*v1alpha1.GenerateIdTokenRequest) (*v1alpha1.GenerateIdTokenResponse, error) {
			return nil, status.Error(codes.PermissionDenied, "denied")
		},
	})

	_, err := client.GenerateIdToken(context.Background(), serviceAccount, "aud")
	assert.Equal(t, codes.PermissionDenied, status.Code(err))
}
