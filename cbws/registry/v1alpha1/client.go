// Package v1alpha1 is the client for the CBWS registry API (registry.cbws.cloud), which manages a
// project's repositories in the container registry and reads the images in them and the manifests
// pushed to each image.
//
// Images themselves are pushed and pulled with any Docker or OCI client at
// {region}.registry.cbws.cloud, which is the Docker registry API and not this one. Images and
// manifests are only read here.
//
// Creating, updating and deleting a repository each return a google.longrunning.Operation, which
// Longrunning reads. The service takes the operation's id from an Idempotency-Key header when the
// caller sends one in the outgoing gRPC metadata, so a retry with the same key returns the first
// operation instead of making the change again.
//
// Every resource is regional:
//
//	projects/{project}/regions/{region}/repositories/{repository}
//	projects/{project}/regions/{region}/repositories/{repository}/images/{image}
//	projects/{project}/regions/{region}/repositories/{repository}/images/{image}/manifests/{digest}
//
// A manifest is read by its digest or by a tag pointing at it, and is always named by its digest.
package v1alpha1

import (
	"context"
	"io"

	"go.cbws.cloud/api/registry/v1alpha1"

	"go.cbws.cloud/sdk/client/grpc"
	"go.cbws.cloud/sdk/internal/defaultscopes"
	"go.cbws.cloud/sdk/option"

	"cloud.google.com/go/longrunning/autogen/longrunningpb"
)

const endpoint = "dns:///registry.cbws.cloud:443"

// DefaultRegion is the region a single resource is addressed in when the caller names none.
const DefaultRegion = "nl-ein"

// AnyRegion is the region that stands for every region, which only ListRepositories accepts.
const AnyRegion = "-"

// NewClient connects to the registry API for one project.
func NewClient(ctx context.Context, project string, opts ...option.ClientOption) (*Client, error) {
	o := []option.ClientOption{
		option.WithEndpoint(endpoint),
		defaultscopes.With("cbws.registry"),
	}
	o = append(o, opts...)

	conn, err := grpc.New(ctx, o...)
	if err != nil {
		return nil, err
	}

	return &Client{
		conn:        conn,
		client:      v1alpha1.NewRegistryServiceClient(conn),
		longrunning: longrunningpb.NewOperationsClient(conn),
		project:     project,
	}, nil
}

type Client struct {
	conn        io.Closer
	client      v1alpha1.RegistryServiceClient
	longrunning longrunningpb.OperationsClient
	project     string
}

// UnderlyingClient returns the generated gRPC client.
func (c Client) UnderlyingClient() v1alpha1.RegistryServiceClient {
	return c.client
}

// Longrunning returns the client for the operations that repository changes return, which the
// registry serves on its own host.
func (c Client) Longrunning() longrunningpb.OperationsClient {
	return c.longrunning
}

// Close releases the connection.
func (c Client) Close() error {
	return c.conn.Close()
}

// RegionName is the client's project in a region, the parent of its repositories.
func (c Client) RegionName(region string) string {
	if region == "" {
		region = DefaultRegion
	}

	return "projects/" + c.project + "/regions/" + region
}

// RepositoryName is the resource name of a repository in the client's project.
func (c Client) RepositoryName(region, repository string) string {
	return c.RegionName(region) + "/repositories/" + repository
}

// ImageName is the resource name of an image in the client's project.
func (c Client) ImageName(region, repository, image string) string {
	return c.RepositoryName(region, repository) + "/images/" + image
}

// ManifestName is the resource name of a manifest in the client's project. The reference is a
// digest, such as sha256:39e9...4819, or a tag, such as v1.4.3.
func (c Client) ManifestName(region, repository, image, reference string) string {
	return c.ImageName(region, repository, image) + "/manifests/" + reference
}
