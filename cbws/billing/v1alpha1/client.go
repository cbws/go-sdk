// Package v1alpha1 is the client for the CBWS billing API (billing.cbws.cloud), which manages
// billing accounts and which billing account an organization, folder or project is billed against.
//
// A billing account belongs to an organization:
//
//	organizations/{organization}/billingAccounts/{billing_account}
//
// Billing info is a singleton on an organization, a folder or a project, and a project without one
// is billed against the nearest ancestor that has one, which ResolveBillingInfo answers:
//
//	organizations/{organization}/billingInfo
//	folders/{folder}/billingInfo
//	projects/{project}/billingInfo
//
// Creating, updating and deleting a billing account, and updating or deleting billing info, each
// return a google.longrunning.Operation, which Longrunning reads. The service finishes the change
// before it answers, so the operation is already done. It does not act on an Idempotency-Key, so a
// retried call makes the change again.
package v1alpha1

import (
	"context"
	"io"

	"go.cbws.cloud/api/billing/v1alpha1"

	"go.cbws.cloud/sdk/client/grpc"
	"go.cbws.cloud/sdk/internal/defaultscopes"
	"go.cbws.cloud/sdk/option"

	"cloud.google.com/go/longrunning/autogen/longrunningpb"
)

const endpoint = "dns:///billing.cbws.cloud:443"

// NewClient connects to the billing API.
func NewClient(ctx context.Context, opts ...option.ClientOption) (*Client, error) {
	o := []option.ClientOption{
		option.WithEndpoint(endpoint),
		defaultscopes.With("cbws.billing"),
	}
	o = append(o, opts...)

	conn, err := grpc.New(ctx, o...)
	if err != nil {
		return nil, err
	}

	return &Client{
		conn:        conn,
		accounts:    v1alpha1.NewBillingAccountsServiceClient(conn),
		info:        v1alpha1.NewBillingInfoServiceClient(conn),
		longrunning: longrunningpb.NewOperationsClient(conn),
	}, nil
}

type Client struct {
	conn        io.Closer
	accounts    v1alpha1.BillingAccountsServiceClient
	info        v1alpha1.BillingInfoServiceClient
	longrunning longrunningpb.OperationsClient
}

// Longrunning returns the client for the operations billing account and billing info changes
// return, which the billing API serves on its own host.
func (c Client) Longrunning() longrunningpb.OperationsClient {
	return c.longrunning
}

// Close releases the connection.
func (c Client) Close() error {
	return c.conn.Close()
}

// OrganizationName is the resource name of an organization, the parent of its billing accounts.
func (c Client) OrganizationName(organization string) string {
	return "organizations/" + organization
}

// BillingAccountName is the resource name of a billing account in an organization.
func (c Client) BillingAccountName(organization, billingAccount string) string {
	return c.OrganizationName(organization) + "/billingAccounts/" + billingAccount
}

// OrganizationBillingInfoName is the resource name of an organization's billing info.
func (c Client) OrganizationBillingInfoName(organization string) string {
	return c.OrganizationName(organization) + "/billingInfo"
}

// FolderBillingInfoName is the resource name of a folder's billing info.
func (c Client) FolderBillingInfoName(folder string) string {
	return "folders/" + folder + "/billingInfo"
}

// ProjectBillingInfoName is the resource name of a project's billing info.
func (c Client) ProjectBillingInfoName(project string) string {
	return "projects/" + project + "/billingInfo"
}
