package v1alpha1

import (
	"context"

	"go.cbws.cloud/api/registry/v1alpha1"

	"cloud.google.com/go/longrunning/autogen/longrunningpb"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

// CreateRepository creates a repository in the client's project, named by id, with the description
// and labels of repository, which may be nil. An empty region is DefaultRegion. The operation's
// response is the Repository created.
func (c Client) CreateRepository(ctx context.Context, region, id string, repository *v1alpha1.Repository) (*longrunningpb.Operation, error) {
	if repository == nil {
		repository = &v1alpha1.Repository{}
	}

	return c.client.CreateRepository(ctx, &v1alpha1.CreateRepositoryRequest{
		Parent:       c.RegionName(region),
		RepositoryId: id,
		Repository:   repository,
	})
}

// UpdateRepository changes the fields named by paths, description and labels, of one repository
// in the client's project to their values in changes. Without paths, the fields set in changes are
// changed. When changes carries an etag and the repository has changed since, the call is refused
// with ABORTED. An empty region is DefaultRegion. The operation's response is the Repository as
// changed.
func (c Client) UpdateRepository(ctx context.Context, region, repository string, changes *v1alpha1.Repository, paths ...string) (*longrunningpb.Operation, error) {
	r := &v1alpha1.Repository{}
	if changes != nil {
		r = proto.CloneOf(changes)
	}
	r.Name = c.RepositoryName(region, repository)

	request := &v1alpha1.UpdateRepositoryRequest{Repository: r}
	if len(paths) > 0 {
		request.UpdateMask = &fieldmaskpb.FieldMask{Paths: paths}
	}

	return c.client.UpdateRepository(ctx, request)
}

// DeleteRepository deletes one repository of the client's project. A repository that still holds
// images is refused with FAILED_PRECONDITION. When etag is not empty and the repository has changed
// since it was read, the call is refused with ABORTED. An empty region is DefaultRegion. The
// operation's response is Empty.
func (c Client) DeleteRepository(ctx context.Context, region, repository, etag string) (*longrunningpb.Operation, error) {
	return c.client.DeleteRepository(ctx, &v1alpha1.DeleteRepositoryRequest{
		Name: c.RepositoryName(region, repository),
		Etag: etag,
	})
}
