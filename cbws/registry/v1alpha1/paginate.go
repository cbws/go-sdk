package v1alpha1

import (
	"context"

	"go.cbws.cloud/api/registry/v1alpha1"

	"github.com/cbws/go-pagination"
)

// PaginateRepositories lists the repositories of the client's project, in every region unless
// WithRegion narrows it.
func (c Client) PaginateRepositories(opts ...PaginateOption) pagination.Paginator {
	settings := paginateSettings{region: AnyRegion}
	for _, opt := range opts {
		opt(&settings)
	}

	return paginate(func(ctx context.Context, size int32, token string) ([]any, string, error) {
		response, err := c.client.ListRepositories(ctx, &v1alpha1.ListRepositoriesRequest{
			Parent:    c.RegionName(settings.region),
			PageSize:  size,
			PageToken: token,
		})
		if err != nil {
			return nil, "", err
		}

		return nodes(response.GetRepositories()), response.GetNextPageToken(), nil
	})
}

// PaginateImages lists the images in one repository, in DefaultRegion unless WithRegion names
// another.
func (c Client) PaginateImages(repository string, opts ...PaginateOption) pagination.Paginator {
	settings := paginateSettings{}
	for _, opt := range opts {
		opt(&settings)
	}

	return paginate(func(ctx context.Context, size int32, token string) ([]any, string, error) {
		response, err := c.client.ListImages(ctx, &v1alpha1.ListImagesRequest{
			Parent:    c.RepositoryName(settings.region, repository),
			PageSize:  size,
			PageToken: token,
		})
		if err != nil {
			return nil, "", err
		}

		return nodes(response.GetImages()), response.GetNextPageToken(), nil
	})
}

// PaginateManifests lists the manifests pushed to one image, most recently pushed first, in
// DefaultRegion unless WithRegion names another.
func (c Client) PaginateManifests(repository, image string, opts ...PaginateOption) pagination.Paginator {
	settings := paginateSettings{}
	for _, opt := range opts {
		opt(&settings)
	}

	return paginate(func(ctx context.Context, size int32, token string) ([]any, string, error) {
		response, err := c.client.ListManifests(ctx, &v1alpha1.ListManifestsRequest{
			Parent:    c.ImageName(settings.region, repository, image),
			PageSize:  size,
			PageToken: token,
		})
		if err != nil {
			return nil, "", err
		}

		return nodes(response.GetManifests()), response.GetNextPageToken(), nil
	})
}

// PaginateOption changes what a listing covers.
type PaginateOption func(*paginateSettings)

type paginateSettings struct {
	region string
}

// WithRegion names the region a listing covers. AnyRegion is accepted by PaginateRepositories
// only.
func WithRegion(region string) PaginateOption {
	return func(s *paginateSettings) {
		if region != "" {
			s.region = region
		}
	}
}

// paginate adapts one page fetch to a paginator that follows the page token.
func paginate(fetch func(ctx context.Context, size int32, token string) ([]any, string, error)) pagination.Paginator {
	return func(ctx context.Context, first, _ *int, _, after pagination.Cursor) (*pagination.Connection, error) {
		var size int32
		if first != nil {
			size = int32(*first) //nolint:gosec // A page size, bounded by the service.
		}
		token := ""
		if after != nil {
			token = after.GetCursor()
		}

		items, next, err := fetch(ctx, size, token)
		if err != nil {
			return nil, err
		}

		connection := &pagination.Connection{}
		for _, item := range items {
			connection.Edges = append(connection.Edges, pagination.Edge{Node: item})
		}
		connection.PageInfo.EndCursor = pagination.StringCursor(next)
		connection.PageInfo.HasNextPage = next != ""

		return connection, nil
	}
}

func nodes[T any](items []T) []any {
	out := make([]any, 0, len(items))
	for _, item := range items {
		out = append(out, item)
	}

	return out
}
