package v1alpha1

import (
	"context"

	"go.cbws.cloud/api/billing/v1alpha1"

	"cloud.google.com/go/longrunning/autogen/longrunningpb"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

// GetBillingAccount reads one billing account of an organization.
func (c Client) GetBillingAccount(ctx context.Context, organization, billingAccount string) (*v1alpha1.BillingAccount, error) {
	return c.accounts.GetBillingAccount(ctx, &v1alpha1.GetBillingAccountRequest{
		Name: c.BillingAccountName(organization, billingAccount),
	})
}

// CreateBillingAccount creates a billing account in an organization with the display name in
// account. The service assigns its id. The operation's response is the BillingAccount created.
func (c Client) CreateBillingAccount(ctx context.Context, organization string, account *v1alpha1.BillingAccount) (*longrunningpb.Operation, error) {
	if account == nil {
		account = &v1alpha1.BillingAccount{}
	}

	return c.accounts.CreateBillingAccount(ctx, &v1alpha1.CreateBillingAccountRequest{
		Parent:         c.OrganizationName(organization),
		BillingAccount: account,
	})
}

// UpdateBillingAccount changes the fields named by paths of one billing account to their values in
// changes. Only display_name can be changed. Without paths, the fields set in changes are changed.
// When changes carries an etag and the account has changed since, the call is refused with ABORTED.
// The operation's response is the BillingAccount as changed.
func (c Client) UpdateBillingAccount(ctx context.Context, organization, billingAccount string, changes *v1alpha1.BillingAccount, paths ...string) (*longrunningpb.Operation, error) {
	a := &v1alpha1.BillingAccount{}
	if changes != nil {
		a = proto.CloneOf(changes)
	}
	a.Name = c.BillingAccountName(organization, billingAccount)

	request := &v1alpha1.UpdateBillingAccountRequest{BillingAccount: a}
	if len(paths) > 0 {
		request.UpdateMask = &fieldmaskpb.FieldMask{Paths: paths}
	}

	return c.accounts.UpdateBillingAccount(ctx, request)
}

// DeleteBillingAccount deletes one billing account of an organization. When etag is not empty and
// the account has changed since it was read, the call is refused with ABORTED. The operation's
// response is Empty.
func (c Client) DeleteBillingAccount(ctx context.Context, organization, billingAccount, etag string) (*longrunningpb.Operation, error) {
	return c.accounts.DeleteBillingAccount(ctx, &v1alpha1.DeleteBillingAccountRequest{
		Name: c.BillingAccountName(organization, billingAccount),
		Etag: etag,
	})
}
