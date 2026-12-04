package v1alpha1

import (
	"context"

	"go.cbws.cloud/sdk/client/grpc"
	"go.cbws.cloud/sdk/internal/defaultscopes"
	"go.cbws.cloud/sdk/option"

	"go.cbws.cloud/api/projects/v1alpha1"

	"cloud.google.com/go/longrunning/autogen/longrunningpb"
)

const endpoint = "dns:///projects.cbws.cloud:443"

func NewClient(ctx context.Context, opts ...option.ClientOption) (*Client, error) {
	o := []option.ClientOption{
		option.WithEndpoint(endpoint),
		defaultscopes.With("cbws.projects"),
	}
	o = append(o, opts...)

	conn, err := grpc.New(ctx, o...)
	if err != nil {
		return nil, err
	}

	return &Client{
		client: v1alpha1.NewProjectsServiceClient(conn),
		// The folders client shares this connection; see foldersClient.
		conn:        conn,
		longrunning: longrunningpb.NewOperationsClient(conn),
	}, nil
}

type Client struct {
	client      v1alpha1.ProjectsServiceClient
	conn        *grpc.GRPCClient
	longrunning longrunningpb.OperationsClient
}

func (c Client) UnderlyingClient() v1alpha1.ProjectsServiceClient {
	return c.client
}

// Longrunning returns the client for the operations that DeleteProject, MoveProject, MoveFolder and
// DeleteFolder return, which the projects API serves on its own host.
func (c Client) Longrunning() longrunningpb.OperationsClient {
	return c.longrunning
}
