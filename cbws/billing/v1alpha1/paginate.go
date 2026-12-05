package v1alpha1

import (
	"context"

	"go.cbws.cloud/api/billing/v1alpha1"

	"github.com/cbws/go-pagination"
)

// PaginateBillingAccounts lists the billing accounts of an organization, ordered by name.
func (c Client) PaginateBillingAccounts(organization string) pagination.Paginator {
	return paginate(func(ctx context.Context, size int32, token string) ([]any, string, error) {
		response, err := c.accounts.ListBillingAccounts(ctx, &v1alpha1.ListBillingAccountsRequest{
			Parent:    c.OrganizationName(organization),
			PageSize:  size,
			PageToken: token,
		})
		if err != nil {
			return nil, "", err
		}

		return nodes(response.GetBillingAccounts()), response.GetNextPageToken(), nil
	})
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
