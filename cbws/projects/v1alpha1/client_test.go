package v1alpha1

import (
	"context"
	"net"
	"strconv"
	"testing"

	policypb "go.cbws.cloud/api/iam/policy/v1alpha1"
	"go.cbws.cloud/api/projects/v1alpha1"
	"go.cbws.cloud/sdk/option"

	"cloud.google.com/go/longrunning/autogen/longrunningpb"
	"github.com/cbws/go-pagination"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

// done is the finished operation the fake answers every long-running call with.
var done = &longrunningpb.Operation{Name: "operations/7f3c", Done: true}

// fakeProjects records every request it is sent, and serves the operations API on the same server,
// as the projects API does. fakeFolders serves the folders API beside it.
type fakeProjects struct {
	v1alpha1.UnimplementedProjectsServiceServer
	longrunningpb.UnimplementedOperationsServer

	requests []proto.Message
}

// fakeFolders is a separate type because the projects and folders services both declare the IAM
// policy methods, so one type cannot embed both unimplemented servers. It records into the same
// list, so a test sees every request in order.
type fakeFolders struct {
	v1alpha1.UnimplementedFoldersServiceServer

	*fakeProjects
}

func (f *fakeProjects) MoveProject(_ context.Context, r *v1alpha1.MoveProjectRequest) (*longrunningpb.Operation, error) {
	f.requests = append(f.requests, r)

	return done, nil
}

// ListFolders answers with two folders, one per page.
func (f *fakeFolders) ListFolders(_ context.Context, r *v1alpha1.ListFoldersRequest) (*v1alpha1.ListFoldersResponse, error) {
	f.requests = append(f.requests, r)
	i, next := 0, "1"
	if r.GetPageToken() != "" {
		i, next = 1, ""
	}

	return &v1alpha1.ListFoldersResponse{
		Folders:       []*v1alpha1.Folder{{Name: "folders/f" + strconv.Itoa(i)}},
		NextPageToken: next,
	}, nil
}

func (f *fakeFolders) GetFolder(_ context.Context, r *v1alpha1.GetFolderRequest) (*v1alpha1.Folder, error) {
	f.requests = append(f.requests, r)

	return &v1alpha1.Folder{Name: r.GetName()}, nil
}

func (f *fakeFolders) CreateFolder(_ context.Context, r *v1alpha1.CreateFolderRequest) (*v1alpha1.Folder, error) {
	f.requests = append(f.requests, r)

	return r.GetFolder(), nil
}

func (f *fakeFolders) UpdateFolder(_ context.Context, r *v1alpha1.UpdateFolderRequest) (*v1alpha1.Folder, error) {
	f.requests = append(f.requests, r)

	return r.GetFolder(), nil
}

func (f *fakeFolders) MoveFolder(_ context.Context, r *v1alpha1.MoveFolderRequest) (*longrunningpb.Operation, error) {
	f.requests = append(f.requests, r)

	return done, nil
}

func (f *fakeFolders) DeleteFolder(_ context.Context, r *v1alpha1.DeleteFolderRequest) (*longrunningpb.Operation, error) {
	f.requests = append(f.requests, r)

	return done, nil
}

func (f *fakeFolders) GetPolicy(_ context.Context, r *policypb.GetPolicyRequest) (*policypb.Policy, error) {
	f.requests = append(f.requests, r)

	return &policypb.Policy{Etag: []byte("e1")}, nil
}

func (f *fakeFolders) SetPolicy(_ context.Context, r *policypb.SetPolicyRequest) (*policypb.Policy, error) {
	f.requests = append(f.requests, r)

	return r.GetPolicy(), nil
}

func (f *fakeProjects) GetOperation(_ context.Context, r *longrunningpb.GetOperationRequest) (*longrunningpb.Operation, error) {
	f.requests = append(f.requests, r)

	return done, nil
}

func newTestClient(t *testing.T) (*Client, *fakeProjects) {
	t.Helper()

	listener := bufconn.Listen(1024 * 1024)
	server := grpc.NewServer()
	fake := &fakeProjects{}
	v1alpha1.RegisterProjectsServiceServer(server, fake)
	v1alpha1.RegisterFoldersServiceServer(server, &fakeFolders{fakeProjects: fake})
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
	t.Cleanup(func() { _ = conn.Close() })

	client, err := NewClient(context.Background(), option.WithGRPCConn(conn), option.WithoutAuthentication())
	if err != nil {
		t.Fatal(err)
	}

	return client, fake
}

// expect compares the requests the fake received with want, in order.
func expect(t *testing.T, fake *fakeProjects, want ...proto.Message) {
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

func TestPaginateFoldersFollowsThePageToken(t *testing.T) {
	client, fake := newTestClient(t)

	var names []string
	var after pagination.Cursor
	for {
		connection, err := client.PaginateFolders("organizations/acme")(context.Background(), nil, nil, nil, after)
		if err != nil {
			t.Fatal(err)
		}
		for _, edge := range connection.Edges {
			names = append(names, edge.Node.(*v1alpha1.Folder).GetName())
		}
		if !connection.PageInfo.HasNextPage {
			break
		}
		after = connection.PageInfo.EndCursor
	}

	if len(names) != 2 || names[1] != "folders/f1" {
		t.Errorf("names = %v, want both pages", names)
	}
	expect(t, fake,
		&v1alpha1.ListFoldersRequest{Parent: "organizations/acme"},
		&v1alpha1.ListFoldersRequest{Parent: "organizations/acme", PageToken: "1"},
	)
}

// TestFolderChanges pins that a folder is named by its bare id, that a parent or destination is
// passed through whole, and that only display_name is in the update mask.
func TestFolderChanges(t *testing.T) {
	client, fake := newTestClient(t)
	ctx := context.Background()

	if _, err := client.GetFolder(ctx, "f0"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.CreateFolder(ctx, "organizations/acme", "Engineering"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.UpdateFolder(ctx, "f0", "Platform", "W/\"3\""); err != nil {
		t.Fatal(err)
	}
	if _, err := client.MoveFolder(ctx, "f0", "folders/f1", "W/\"4\""); err != nil {
		t.Fatal(err)
	}
	if _, err := client.DeleteFolder(ctx, "f0", "W/\"5\""); err != nil {
		t.Fatal(err)
	}

	expect(t, fake,
		&v1alpha1.GetFolderRequest{Name: "folders/f0"},
		&v1alpha1.CreateFolderRequest{Folder: &v1alpha1.Folder{Parent: "organizations/acme", DisplayName: "Engineering"}},
		&v1alpha1.UpdateFolderRequest{
			Folder:     &v1alpha1.Folder{Name: "folders/f0", DisplayName: "Platform", Etag: "W/\"3\""},
			UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"display_name"}},
		},
		&v1alpha1.MoveFolderRequest{Name: "folders/f0", DestinationParent: "folders/f1", Etag: "W/\"4\""},
		&v1alpha1.DeleteFolderRequest{Name: "folders/f0", Etag: "W/\"5\""},
	)
}

func TestMoveProjectNamesTheProjectByItsID(t *testing.T) {
	client, fake := newTestClient(t)

	op, err := client.MoveProject(context.Background(), "my-project", "folders/f1", "W/\"2\"")
	if err != nil {
		t.Fatal(err)
	}
	if !op.GetDone() {
		t.Errorf("operation = %v, want the one the service returned", op)
	}

	expect(t, fake, &v1alpha1.MoveProjectRequest{
		Name:              "projects/my-project",
		DestinationParent: "folders/f1",
		Etag:              "W/\"2\"",
	})
}

// TestFolderIAMPolicyGoesToTheFoldersService pins that a folder's policy is read and written on the
// folders service, named by the folder's resource name.
func TestFolderIAMPolicyGoesToTheFoldersService(t *testing.T) {
	client, fake := newTestClient(t)
	ctx := context.Background()

	policy, err := client.GetFolderIAMPolicy(ctx, "f0")
	if err != nil {
		t.Fatal(err)
	}
	policy.Bindings = []*policypb.Binding{{Role: "roles/viewer", Members: []string{"user:a@example.com"}}}
	if _, err := client.SetFolderIAMPolicy(ctx, "f0", policy); err != nil {
		t.Fatal(err)
	}

	expect(t, fake,
		&policypb.GetPolicyRequest{Resource: "folders/f0"},
		&policypb.SetPolicyRequest{Resource: "folders/f0", Policy: &policypb.Policy{
			Etag:     []byte("e1"),
			Bindings: []*policypb.Binding{{Role: "roles/viewer", Members: []string{"user:a@example.com"}}},
		}},
	)
}

func TestLongrunningReachesTheProjectsAPI(t *testing.T) {
	client, fake := newTestClient(t)

	op, err := client.Longrunning().GetOperation(context.Background(), &longrunningpb.GetOperationRequest{Name: "operations/7f3c"})
	if err != nil {
		t.Fatal(err)
	}
	if op.GetName() != "operations/7f3c" || len(fake.requests) != 1 {
		t.Errorf("GetOperation = %v, requests = %v", op, fake.requests)
	}
}
