package idtoken

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.cbws.cloud/api/iam/v1alpha1"
	serviceaccount "go.cbws.cloud/sdk/oauth2/service-account"
	"go.cbws.cloud/sdk/option"

	"golang.org/x/oauth2"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const serviceAccount = "projects/project-1/serviceAccounts/sa@project-1.iam-sa.cbws.xyz"

type fakeIAM struct {
	v1alpha1.UnimplementedIAMServiceServer

	received chan *v1alpha1.GenerateIdTokenRequest
	expiry   time.Time
}

func (f *fakeIAM) GenerateIdToken(_ context.Context, r *v1alpha1.GenerateIdTokenRequest) (*v1alpha1.GenerateIdTokenResponse, error) {
	f.received <- r

	return &v1alpha1.GenerateIdTokenResponse{Token: "id-1", ExpireTime: timestamppb.New(f.expiry)}, nil
}

// serveIAM starts a fake IAM and returns the client options that reach it
// without authenticating.
func serveIAM(t *testing.T, server *fakeIAM) []option.ClientOption {
	t.Helper()

	lis := bufconn.Listen(1024 * 1024)
	s := grpc.NewServer()
	v1alpha1.RegisterIAMServiceServer(s, server)

	go func() {
		if err := s.Serve(lis); err != nil && !errors.Is(err, grpc.ErrServerStopped) {
			t.Errorf("server: %v", err)
		}
	}()
	t.Cleanup(s.Stop)

	return []option.ClientOption{
		option.WithEndpoint("bufnet"),
		option.WithoutAuthentication(),
		option.WithGRPCDialOption(grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) {
			return lis.Dial()
		})),
		option.WithGRPCDialOption(grpc.WithTransportCredentials(insecure.NewCredentials())),
	}
}

func keyFile(t *testing.T) []byte {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)

	data, err := json.Marshal(serviceaccount.Credentials{
		Type:         serviceaccount.KeyType,
		ProjectName:  "project-1",
		PrivateKeyID: "key-1",
		PrivateKey:   string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
		ClientEmail:  "sa@project-1.iam-sa.cbws.xyz",
		ClientID:     "client-1",
	})
	require.NoError(t, err)

	return data
}

func TestNewTokenSourceAsksIAMForTheNamedAccount(t *testing.T) {
	expiry := time.Now().Add(time.Hour).Truncate(time.Second)
	server := &fakeIAM{received: make(chan *v1alpha1.GenerateIdTokenRequest, 1), expiry: expiry}

	source, err := NewTokenSource(context.Background(), "https://verifier.example",
		WithServiceAccount(serviceAccount),
		WithEmail(),
		WithClientOptions(serveIAM(t, server)...),
	)
	require.NoError(t, err)

	token, err := source.Token()
	require.NoError(t, err)

	assert.Equal(t, "id-1", token.AccessToken)
	assert.True(t, token.Expiry.Equal(expiry), "expiry %s", token.Expiry)

	received := <-server.received
	assert.Equal(t, serviceAccount, received.GetName())
	assert.Equal(t, "https://verifier.example", received.GetAudience())
	assert.True(t, received.GetIncludeEmail())
}

func TestNewTokenSourceReusesItsToken(t *testing.T) {
	server := &fakeIAM{received: make(chan *v1alpha1.GenerateIdTokenRequest, 2), expiry: time.Now().Add(time.Hour)}

	source, err := NewTokenSource(context.Background(), "aud",
		WithServiceAccount(serviceAccount),
		WithClientOptions(serveIAM(t, server)...),
	)
	require.NoError(t, err)

	for range 2 {
		_, err := source.Token()
		require.NoError(t, err)
	}

	assert.Len(t, server.received, 1, "a token with most of its lifetime left is served again")
}

// Only the metadata endpoint can attest a machine, so a request for machine
// claims anywhere else is refused rather than answered without them.
func TestNewTokenSourceRefusesMachineClaimsWithoutAMachine(t *testing.T) {
	for name, opts := range map[string][]Option{
		"named account": {WithServiceAccount(serviceAccount)},
		"key":           {WithClientOptions(option.WithCredentialsJSON(keyFile(t)))},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := NewTokenSource(context.Background(), "aud", append(opts, WithMachineClaims())...)

			assert.ErrorIs(t, err, ErrNoMachine)
		})
	}
}

func TestNewTokenSourceRequiresAnAudience(t *testing.T) {
	_, err := NewTokenSource(context.Background(), "", WithServiceAccount(serviceAccount))
	require.Error(t, err)
}

// A service account key mints for its own account, which IAM allows without
// a grant.
func TestResolveTakesTheAccountOfAKey(t *testing.T) {
	s := settings{clientOptions: []option.ClientOption{option.WithCredentialsJSON(keyFile(t))}}

	got, err := s.resolve(context.Background())
	require.NoError(t, err)

	assert.Equal(t, target{serviceAccount: serviceAccount}, got)
}

func TestResolveRefusesCredentialsOfNoServiceAccount(t *testing.T) {
	for name, opt := range map[string]option.ClientOption{
		"token source":           option.WithTokenSource(oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "at"})),
		"without authentication": option.WithoutAuthentication(),
	} {
		t.Run(name, func(t *testing.T) {
			s := settings{clientOptions: []option.ClientOption{opt}}

			_, err := s.resolve(context.Background())

			assert.ErrorIs(t, err, ErrUnsupportedCredentials)
		})
	}
}
