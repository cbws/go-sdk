package v1alpha1

import (
	"context"

	"go.cbws.cloud/api/billing/v1alpha1"

	"cloud.google.com/go/longrunning/autogen/longrunningpb"
)

// GetBillingInfo reads the billing info set explicitly on the resource name builds with
// OrganizationBillingInfoName, FolderBillingInfoName or ProjectBillingInfoName. A folder or
// project with none set is refused with NOT_FOUND; ResolveBillingInfo answers what it is billed
// against instead.
func (c Client) GetBillingInfo(ctx context.Context, name string) (*v1alpha1.BillingInfo, error) {
	return c.info.GetBillingInfo(ctx, &v1alpha1.GetBillingInfoRequest{
		Name: name,
	})
}

// UpdateBillingInfo sets the billing account, a name BillingAccountName builds, that the resource
// name names is billed against, creating its billing info when none was set yet. When etag is not
// empty and the billing info has changed since it was read, the call is refused with ABORTED. The
// operation's response is the BillingInfo as set.
func (c Client) UpdateBillingInfo(ctx context.Context, name, billingAccount, etag string) (*longrunningpb.Operation, error) {
	return c.info.UpdateBillingInfo(ctx, &v1alpha1.UpdateBillingInfoRequest{
		BillingInfo: &v1alpha1.BillingInfo{
			Name:           name,
			BillingAccount: billingAccount,
			Etag:           etag,
		},
	})
}

// DeleteBillingInfo removes the billing info set on a folder or project, which then resolves from
// its parent again. An organization's is refused with FAILED_PRECONDITION. When etag is not empty
// and the billing info has changed since it was read, the call is refused with ABORTED. The
// operation's response is Empty.
func (c Client) DeleteBillingInfo(ctx context.Context, name, etag string) (*longrunningpb.Operation, error) {
	return c.info.DeleteBillingInfo(ctx, &v1alpha1.DeleteBillingInfoRequest{
		Name: name,
		Etag: etag,
	})
}

// ResolveBillingInfo answers which billing account a project is billed against: its own billing
// info, else the nearest ancestor folder's, else its organization's. The response also names the
// billing info the account was taken from.
func (c Client) ResolveBillingInfo(ctx context.Context, project string) (*v1alpha1.ResolveBillingInfoResponse, error) {
	return c.info.ResolveBillingInfo(ctx, &v1alpha1.ResolveBillingInfoRequest{
		Name: "projects/" + project,
	})
}
