package v1alpha1

import (
	"context"
	"fmt"

	"github.com/cbws/go-pagination"
	"google.golang.org/genproto/googleapis/longrunning"
	"google.golang.org/protobuf/types/known/fieldmaskpb"

	"go.cbws.cloud/api/projects/v1alpha1"
)

// foldersClient builds a FoldersServiceClient on Client's existing connection, since folders are
// served by the same endpoint as projects.
func (c Client) foldersClient() v1alpha1.FoldersServiceClient {
	return v1alpha1.NewFoldersServiceClient(c.conn)
}

// PaginateFolders lists the folders directly in parent, organizations/{uuid} or folders/{uuid}.
func (c Client) PaginateFolders(parent string) pagination.Paginator {
	r := v1alpha1.ListFoldersRequest{Parent: parent}

	return func(ctx context.Context, first, last *int, before, after pagination.Cursor) (*pagination.Connection, error) {
		connection := &pagination.Connection{
			PageInfo: pagination.PageInfo{},
		}
		if first != nil {
			r.PageSize = int32(*first)
		}
		if after != nil {
			r.PageToken = after.GetCursor()
		}

		response, err := c.foldersClient().ListFolders(ctx, &r)
		if err != nil {
			return nil, err
		}
		for _, folder := range response.Folders {
			connection.Edges = append(connection.Edges, pagination.Edge{
				Node: folder,
			})
		}
		connection.PageInfo.EndCursor = pagination.StringCursor(response.NextPageToken)
		connection.PageInfo.HasNextPage = response.NextPageToken != ""

		return connection, nil
	}
}

// GetFolder reads the folder whose id is name, the UUID without the folders/ prefix.
func (c Client) GetFolder(ctx context.Context, name string) (*v1alpha1.Folder, error) {
	return c.foldersClient().GetFolder(ctx, &v1alpha1.GetFolderRequest{
		Name: fmt.Sprintf("folders/%s", name),
	})
}

// CreateFolder creates a folder in parent, organizations/{uuid} or folders/{uuid}. The service
// assigns its id. A display name already used by a folder in the same parent is refused with
// ALREADY_EXISTS.
func (c Client) CreateFolder(ctx context.Context, parent, displayName string) (*v1alpha1.Folder, error) {
	return c.foldersClient().CreateFolder(ctx, &v1alpha1.CreateFolderRequest{
		Folder: &v1alpha1.Folder{
			Parent:      parent,
			DisplayName: displayName,
		},
	})
}

// UpdateFolder renames the folder whose id is name, the only field the service lets this RPC
// change. When etag is not empty and the folder has changed since it was read, the call is refused.
func (c Client) UpdateFolder(ctx context.Context, name, displayName, etag string) (*v1alpha1.Folder, error) {
	return c.foldersClient().UpdateFolder(ctx, &v1alpha1.UpdateFolderRequest{
		Folder: &v1alpha1.Folder{
			Name:        fmt.Sprintf("folders/%s", name),
			DisplayName: displayName,
			Etag:        etag,
		},
		UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"display_name"}},
	})
}

// MoveFolder moves the folder whose id is name, with everything in it, to destinationParent,
// organizations/{uuid} or folders/{uuid}, which must be in the folder's own organization. A
// destination inside the folder itself is refused with INVALID_ARGUMENT. When etag is not empty and
// the folder has changed since it was read, the call is refused with ABORTED. Longrunning reads the
// operation it returns.
func (c Client) MoveFolder(ctx context.Context, name, destinationParent, etag string) (*longrunning.Operation, error) {
	return c.foldersClient().MoveFolder(ctx, &v1alpha1.MoveFolderRequest{
		Name:              fmt.Sprintf("folders/%s", name),
		DestinationParent: destinationParent,
		Etag:              etag,
	})
}

// DeleteFolder deletes the folder whose id is name. A folder that still holds a folder or a project
// is refused with FAILED_PRECONDITION. When etag is not empty and the folder has changed since it
// was read, the call is refused with ABORTED. Longrunning reads the operation it returns.
func (c Client) DeleteFolder(ctx context.Context, name, etag string) (*longrunning.Operation, error) {
	return c.foldersClient().DeleteFolder(ctx, &v1alpha1.DeleteFolderRequest{
		Name: fmt.Sprintf("folders/%s", name),
		Etag: etag,
	})
}
