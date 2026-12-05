package v1alpha1

import (
	"context"
	"net"
	"strconv"
	"testing"

	"go.cbws.cloud/api/billing/v1alpha1"
	"go.cbws.cloud/sdk/option"

	"cloud.google.com/go/longrunning/autogen/longrunningpb"
	"github.com/cbws/go-pagination"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

// done is the finished operation the fake answers every change with.
var done = &longrunningpb.Operation{Name: "operations/7f3c", Done: true}

// fakeBilling records every request it is sent, and the Idempotency-Key of each, and serves the
// operations API on the same server, as the billing API does.
type fakeBilling struct {
	v1alpha1.UnimplementedBillingAccountsServiceServer
	v1alpha1.UnimplementedBillingInfoServiceServer
	longrunningpb.UnimplementedOperationsServer

	requests []proto.Message
	keys     []string
}

func (f *fakeBilling) record(ctx context.Context, r proto.Message) {
	f.requests = append(f.requests, r)
	md, _ := metadata.FromIncomingContext(ctx)
	f.keys = append(f.keys, md.Get("idempotency-key")...)
}

// ListBillingAccounts answers with two accounts, one per page.
func (f *fakeBilling) ListBillingAccounts(ctx context.Context, r *v1alpha1.ListBillingAccountsRequest) (*v1alpha1.ListBillingAccountsResponse, error) {
	f.record(ctx, r)
	i, next := 0, "1"
	if r.GetPageToken() != "" {
		i, next = 1, ""
	}

	return &v1alpha1.ListBillingAccountsResponse{
		BillingAccounts: []*v1alpha1.BillingAccount{{Name: r.GetParent() + "/billingAccounts/a" + strconv.Itoa(i)}},
		NextPageToken:   next,
	}, nil
}

func (f *fakeBilling) GetBillingAccount(ctx context.Context, r *v1alpha1.GetBillingAccountRequest) (*v1alpha1.BillingAccount, error) {
	f.record(ctx, r)

	return &v1alpha1.BillingAccount{Name: r.GetName()}, nil
}

func (f *fakeBilling) CreateBillingAccount(ctx context.Context, r *v1alpha1.CreateBillingAccountRequest) (*longrunningpb.Operation, error) {
	f.record(ctx, r)

	return done, nil
}

func (f *fakeBilling) UpdateBillingAccount(ctx context.Context, r *v1alpha1.UpdateBillingAccountRequest) (*longrunningpb.Operation, error) {
	f.record(ctx, r)

	return done, nil
}

func (f *fakeBilling) DeleteBillingAccount(ctx context.Context, r *v1alpha1.DeleteBillingAccountRequest) (*longrunningpb.Operation, error) {
	f.record(ctx, r)

	return done, nil
}

func (f *fakeBilling) GetBillingInfo(ctx context.Context, r *v1alpha1.GetBillingInfoRequest) (*v1alpha1.BillingInfo, error) {
	f.record(ctx, r)

	return &v1alpha1.BillingInfo{Name: r.GetName()}, nil
}

func (f *fakeBilling) UpdateBillingInfo(ctx context.Context, r *v1alpha1.UpdateBillingInfoRequest) (*longrunningpb.Operation, error) {
	f.record(ctx, r)

	return done, nil
}

func (f *fakeBilling) DeleteBillingInfo(ctx context.Context, r *v1alpha1.DeleteBillingInfoRequest) (*longrunningpb.Operation, error) {
	f.record(ctx, r)

	return done, nil
}

func (f *fakeBilling) ResolveBillingInfo(ctx context.Context, r *v1alpha1.ResolveBillingInfoRequest) (*v1alpha1.ResolveBillingInfoResponse, error) {
	f.record(ctx, r)

	return &v1alpha1.ResolveBillingInfoResponse{
		BillingAccount: "organizations/acme/billingAccounts/a0",
		Source:         "folders/eng/billingInfo",
	}, nil
}

func (f *fakeBilling) GetOperation(ctx context.Context, r *longrunningpb.GetOperationRequest) (*longrunningpb.Operation, error) {
	f.record(ctx, r)

	return &longrunningpb.Operation{Name: r.GetName(), Done: true}, nil
}

func newTestClient(t *testing.T) (*Client, *fakeBilling) {
	t.Helper()

	listener := bufconn.Listen(1024 * 1024)
	server := grpc.NewServer()
	fake := &fakeBilling{}
	v1alpha1.RegisterBillingAccountsServiceServer(server, fake)
	v1alpha1.RegisterBillingInfoServiceServer(server, fake)
	longrunningpb.RegisterOperationsServer(server, fake)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)

	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return listener.DialContext(ctx) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		t.Fatal(err)
	}

	client, err := NewClient(context.Background(), option.WithGRPCConn(conn), option.WithoutAuthentication())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })

	return client, fake
}

// collect follows a paginator's page token to the end and returns the names it listed.
func collect(t *testing.T, p pagination.Paginator) []string {
	t.Helper()

	var names []string
	var after pagination.Cursor
	for {
		connection, err := p(context.Background(), nil, nil, nil, after)
		if err != nil {
			t.Fatal(err)
		}
		for _, edge := range connection.Edges {
			names = append(names, edge.Node.(interface{ GetName() string }).GetName())
		}
		if !connection.PageInfo.HasNextPage {
			return names
		}
		after = connection.PageInfo.EndCursor
	}
}

// expect compares the requests the fake received with want, in order.
func expect(t *testing.T, fake *fakeBilling, want ...proto.Message) {
	t.Helper()

	if len(fake.requests) != len(want) {
		t.Fatalf("sent %d requests, want %d: %v", len(fake.requests), len(want), fake.requests)
	}
	for i := range want {
		if !proto.Equal(fake.requests[i], want[i]) {
			t.Errorf("request %d = %v, want %v", i, fake.requests[i], want[i])
		}
	}
}

func TestPaginateBillingAccountsFollowsThePageToken(t *testing.T) {
	client, fake := newTestClient(t)

	names := collect(t, client.PaginateBillingAccounts("acme"))

	if len(names) != 2 || names[1] != "organizations/acme/billingAccounts/a1" {
		t.Errorf("names = %v, want both pages", names)
	}
	expect(t, fake,
		&v1alpha1.ListBillingAccountsRequest{Parent: "organizations/acme"},
		&v1alpha1.ListBillingAccountsRequest{Parent: "organizations/acme", PageToken: "1"},
	)
}

func TestBillingAccountChanges(t *testing.T) {
	client, fake := newTestClient(t)
	ctx := context.Background()

	if _, err := client.GetBillingAccount(ctx, "acme", "a0"); err != nil {
		t.Fatal(err)
	}
	keyed := metadata.AppendToOutgoingContext(ctx, "Idempotency-Key", "0b6f")
	account := &v1alpha1.BillingAccount{DisplayName: "Acme"}
	if _, err := client.CreateBillingAccount(keyed, "acme", account); err != nil {
		t.Fatal(err)
	}
	changes := &v1alpha1.BillingAccount{DisplayName: "Acme B.V.", Etag: "W/\"3\""}
	if _, err := client.UpdateBillingAccount(ctx, "acme", "a0", changes, "display_name"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.UpdateBillingAccount(ctx, "acme", "a0", &v1alpha1.BillingAccount{DisplayName: "Acme"}); err != nil {
		t.Fatal(err)
	}
	op, err := client.DeleteBillingAccount(ctx, "acme", "a0", "W/\"4\"")
	if err != nil {
		t.Fatal(err)
	}

	expect(t, fake,
		&v1alpha1.GetBillingAccountRequest{Name: "organizations/acme/billingAccounts/a0"},
		&v1alpha1.CreateBillingAccountRequest{
			Parent:         "organizations/acme",
			BillingAccount: &v1alpha1.BillingAccount{DisplayName: "Acme"},
		},
		&v1alpha1.UpdateBillingAccountRequest{
			BillingAccount: &v1alpha1.BillingAccount{
				Name:        "organizations/acme/billingAccounts/a0",
				DisplayName: "Acme B.V.",
				Etag:        "W/\"3\"",
			},
			UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"display_name"}},
		},
		&v1alpha1.UpdateBillingAccountRequest{
			BillingAccount: &v1alpha1.BillingAccount{
				Name:        "organizations/acme/billingAccounts/a0",
				DisplayName: "Acme",
			},
		},
		&v1alpha1.DeleteBillingAccountRequest{Name: "organizations/acme/billingAccounts/a0", Etag: "W/\"4\""},
	)
	if len(fake.keys) != 1 || fake.keys[0] != "0b6f" {
		t.Errorf("Idempotency-Key received = %v, want the caller's on create only", fake.keys)
	}
	if changes.GetName() != "" {
		t.Errorf("UpdateBillingAccount named the caller's changes %q, want them left as they were", changes.GetName())
	}
	if !op.GetDone() || op.GetName() != done.GetName() {
		t.Errorf("DeleteBillingAccount returned %v, want the service's operation", op)
	}
}

func TestBillingInfo(t *testing.T) {
	client, fake := newTestClient(t)
	ctx := context.Background()
	account := client.BillingAccountName("acme", "a0")

	if _, err := client.GetBillingInfo(ctx, client.OrganizationBillingInfoName("acme")); err != nil {
		t.Fatal(err)
	}
	if _, err := client.UpdateBillingInfo(ctx, client.FolderBillingInfoName("eng"), account, "W/\"1\""); err != nil {
		t.Fatal(err)
	}
	if _, err := client.DeleteBillingInfo(ctx, client.ProjectBillingInfoName("web"), ""); err != nil {
		t.Fatal(err)
	}
	resolved, err := client.ResolveBillingInfo(ctx, "web")
	if err != nil {
		t.Fatal(err)
	}

	expect(t, fake,
		&v1alpha1.GetBillingInfoRequest{Name: "organizations/acme/billingInfo"},
		&v1alpha1.UpdateBillingInfoRequest{BillingInfo: &v1alpha1.BillingInfo{
			Name:           "folders/eng/billingInfo",
			BillingAccount: "organizations/acme/billingAccounts/a0",
			Etag:           "W/\"1\"",
		}},
		&v1alpha1.DeleteBillingInfoRequest{Name: "projects/web/billingInfo"},
		&v1alpha1.ResolveBillingInfoRequest{Name: "projects/web"},
	)
	if resolved.GetSource() != "folders/eng/billingInfo" {
		t.Errorf("ResolveBillingInfo = %v, want the service's answer", resolved)
	}
}

func TestLongrunningReachesTheBillingAPI(t *testing.T) {
	client, fake := newTestClient(t)

	op, err := client.Longrunning().GetOperation(context.Background(), &longrunningpb.GetOperationRequest{Name: "operations/7f3c"})
	if err != nil {
		t.Fatal(err)
	}
	if op.GetName() != "operations/7f3c" || len(fake.requests) != 1 {
		t.Errorf("GetOperation = %v, requests = %v", op, fake.requests)
	}
}
