// Package idtoken mints and validates OpenID Connect ID tokens for a service
// account, which prove its identity to a party outside CBWS, such as a
// service that accepts CBWS workloads as an identity provider. The verifier
// checks them against the OIDC discovery document of
// https://accounts.cbws.cloud/, which Validate does.
//
// A standard token identifies a service account, never a machine, whichever
// way it was minted. A full token, which only the metadata endpoint mints,
// also carries the claims compute attests about the machine. Every process on
// the machine can get one. The verifier reads the claims with
// Payload.Machine.
//
// NewTokenSource finds credentials the way every client in this SDK does and
// picks the way to mint an ID token from what it finds:
//
//   - a service account key asks IAM for an ID token for the account itself,
//     which needs no grant;
//   - the metadata endpoint of a CBWS machine mints one for the service
//     account attached to the machine, where the machine runs Metadata
//     Service v2;
//   - any other credentials, such as a CBWS CLI login, belong to no service
//     account and are refused, unless WithServiceAccount names an account
//     the caller may mint ID tokens for.
package idtoken

import (
	"context"
	"errors"
	"fmt"

	iam "go.cbws.cloud/sdk/cbws/iam/v1alpha1"
	"go.cbws.cloud/sdk/internal/defaultscopes"
	creds "go.cbws.cloud/sdk/oauth2"
	"go.cbws.cloud/sdk/oauth2/metadata"
	"go.cbws.cloud/sdk/oauth2/refresh"
	serviceaccount "go.cbws.cloud/sdk/oauth2/service-account"
	"go.cbws.cloud/sdk/option"

	"golang.org/x/oauth2"
)

// ErrUnsupportedCredentials reports credentials that belong to no service
// account, so that there is no account to mint an ID token for.
var ErrUnsupportedCredentials = errors.New("idtoken: these credentials belong to no service account; name one with WithServiceAccount")

// ErrNoMachine reports a request for machine claims that is not minted by the
// metadata endpoint of a CBWS machine, so that there is no machine to attest.
var ErrNoMachine = errors.New("idtoken: machine claims are only minted by the metadata endpoint of a CBWS machine")

// Option configures NewTokenSource.
type Option func(*settings)

type settings struct {
	serviceAccount string
	includeEmail   bool
	machineClaims  bool
	clientOptions  []option.ClientOption
}

// WithServiceAccount mints ID tokens for the named service account, a
// resource name as iam.ServiceAccountName returns it, through IAM and with
// the caller's credentials. The caller needs permission to generate ID
// tokens for the account unless it is that account.
func WithServiceAccount(name string) Option {
	return func(s *settings) {
		s.serviceAccount = name
	}
}

// WithEmail asks for ID tokens that carry the service account's email address
// in their email claim, with email_verified set.
func WithEmail() Option {
	return func(s *settings) {
		s.includeEmail = true
	}
}

// WithMachineClaims asks for full ID tokens, which carry the claims compute
// attests about the machine: its project, name, ID, zone and creation time.
// Every audience the token is sent to learns them, and also the ID and email
// address of the compute service agent that asked for the token.
//
// Only the metadata endpoint of a CBWS machine mints such tokens. With any
// other credentials, or with WithServiceAccount, NewTokenSource returns
// ErrNoMachine rather than a source of tokens without the claims.
func WithMachineClaims() Option {
	return func(s *settings) {
		s.machineClaims = true
	}
}

// WithClientOptions sets the options credentials are found with and IAM is
// called with, such as option.WithCredentialsFile.
func WithClientOptions(opts ...option.ClientOption) Option {
	return func(s *settings) {
		s.clientOptions = append(s.clientOptions, opts...)
	}
}

// NewTokenSource returns a source of ID tokens addressed to audience, which
// becomes their aud claim. Each token is returned in AccessToken, so that
// oauth2.NewClient and similar present it as the bearer token. The source
// reuses its token and fetches the replacement before it expires.
//
// Every fetch is made on ctx, so a source meant to outlive a request is built
// on a context without that request's cancellation.
func NewTokenSource(ctx context.Context, audience string, opts ...Option) (oauth2.TokenSource, error) {
	if audience == "" {
		return nil, errors.New("idtoken: an audience is required")
	}

	var s settings
	for _, opt := range opts {
		opt(&s)
	}

	t, err := s.resolve(ctx)
	if err != nil {
		return nil, err
	}

	if t.metadata {
		var metadataOptions []metadata.IDTokenOption
		if s.includeEmail {
			metadataOptions = append(metadataOptions, metadata.WithEmail())
		}
		if s.machineClaims {
			metadataOptions = append(metadataOptions, metadata.WithFullFormat())
		}

		return metadata.IDTokenSource(ctx, audience, metadataOptions...), nil
	}

	if s.machineClaims {
		return nil, ErrNoMachine
	}

	return refresh.NewTokenSource(iamSource{
		ctx:            ctx,
		serviceAccount: t.serviceAccount,
		audience:       audience,
		includeEmail:   s.includeEmail,
		clientOptions:  s.clientOptions,
	}), nil
}

// target is where an ID token is minted: by the metadata endpoint, or by IAM
// for serviceAccount.
type target struct {
	metadata       bool
	serviceAccount string
}

// resolve decides where ID tokens are minted. A named service account always
// goes to IAM, since only IAM can mint for an account other than the caller.
func (s settings) resolve(ctx context.Context) (target, error) {
	if s.serviceAccount != "" {
		return target{serviceAccount: s.serviceAccount}, nil
	}

	credentials, err := s.credentials(ctx)
	if err != nil {
		return target{}, err
	}

	switch credentials.Kind() {
	case creds.KindMetadata:
		return target{metadata: true}, nil

	case creds.KindServiceAccountKey:
		key, err := serviceaccount.ParseCredentials(credentials.JSON)
		if err != nil {
			return target{}, fmt.Errorf("idtoken: %w", err)
		}

		return target{serviceAccount: iam.ServiceAccountName(key.ProjectName, key.ClientEmail)}, nil

	default:
		return target{}, ErrUnsupportedCredentials
	}
}

// credentials finds the credentials an IAM client built with the same options
// would use, so that the account an ID token is minted for is the one that
// asks IAM for it.
func (s settings) credentials(ctx context.Context) (*creds.Credentials, error) {
	var ds option.DialSettings
	defaultscopes.With("cbws.iam").Apply(&ds)
	for _, opt := range s.clientOptions {
		opt.Apply(&ds)
	}

	if err := ds.Validate(); err != nil {
		return nil, fmt.Errorf("idtoken: %w", err)
	}
	if ds.NoAuth {
		return nil, ErrUnsupportedCredentials
	}

	credentials, err := ds.Creds(ctx)
	if err != nil {
		return nil, fmt.Errorf("idtoken: %w", err)
	}

	return credentials, nil
}

// iamSource is a source that always asks IAM for an ID token.
//
// It connects for each token rather than holding a connection, since a token
// source has no Close and a new token is needed only about once per lifetime.
type iamSource struct {
	ctx            context.Context
	serviceAccount string
	audience       string
	includeEmail   bool
	clientOptions  []option.ClientOption
}

func (s iamSource) Token() (*oauth2.Token, error) {
	client, err := iam.NewClient(s.ctx, s.clientOptions...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = client.Close() }()

	var opts []iam.IdTokenOption
	if s.includeEmail {
		opts = append(opts, iam.WithEmail())
	}

	return client.GenerateIdToken(s.ctx, s.serviceAccount, s.audience, opts...)
}
