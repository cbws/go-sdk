package v1alpha1

import (
	"context"
	"fmt"

	"google.golang.org/genproto/googleapis/longrunning"

	"go.cbws.cloud/api/projects/v1alpha1"
)

// MoveProject moves the project whose id is name, without the projects/ prefix, to
// destinationParent, organizations/{uuid} or folders/{uuid}, which must be in the project's own
// organization. When etag is not empty and the project has changed since it was read, the call is
// refused with ABORTED. Longrunning reads the operation it returns.
func (c Client) MoveProject(ctx context.Context, name, destinationParent, etag string) (*longrunning.Operation, error) {
	return c.client.MoveProject(ctx, &v1alpha1.MoveProjectRequest{
		Name:              fmt.Sprintf("projects/%s", name),
		DestinationParent: destinationParent,
		Etag:              etag,
	})
}
