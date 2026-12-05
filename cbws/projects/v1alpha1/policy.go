package v1alpha1

import (
	"context"
	"fmt"

	"go.cbws.cloud/api/iam/policy/v1alpha1"
)

func (c Client) GetIAMPolicy(ctx context.Context, name string) (*v1alpha1.Policy, error) {
	return c.UnderlyingClient().GetPolicy(ctx, &v1alpha1.GetPolicyRequest{
		Resource: fmt.Sprintf("projects/%s", name),
	})
}

func (c Client) SetIAMPolicy(ctx context.Context, name string, policy *v1alpha1.Policy) (*v1alpha1.Policy, error) {
	return c.UnderlyingClient().SetPolicy(ctx, &v1alpha1.SetPolicyRequest{
		Resource: fmt.Sprintf("projects/%s", name),
		Policy:   policy,
	})
}

// GetFolderIAMPolicy reads the IAM policy of the folder whose id is name, the UUID without the
// folders/ prefix.
func (c Client) GetFolderIAMPolicy(ctx context.Context, name string) (*v1alpha1.Policy, error) {
	return c.foldersClient().GetPolicy(ctx, &v1alpha1.GetPolicyRequest{
		Resource: fmt.Sprintf("folders/%s", name),
	})
}

// SetFolderIAMPolicy replaces the IAM policy of the folder whose id is name. The policy applies to
// every folder and project inside it. When policy carries the etag last read and the policy has
// changed since, the call is refused.
func (c Client) SetFolderIAMPolicy(ctx context.Context, name string, policy *v1alpha1.Policy) (*v1alpha1.Policy, error) {
	return c.foldersClient().SetPolicy(ctx, &v1alpha1.SetPolicyRequest{
		Resource: fmt.Sprintf("folders/%s", name),
		Policy:   policy,
	})
}
