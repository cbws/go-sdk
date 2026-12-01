package v1alpha1

import (
	"context"
	"net"
	"strconv"
	"testing"

	"go.cbws.cloud/api/registry/v1alpha1"
	"go.cbws.cloud/sdk/option"

	"cloud.google.com/go/longrunning/autogen/longrunningpb"
	"github.com/cbws/go-pagination"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/proto"
)

// fakeRegistry answers every listing with two repositories, images or manifests, one per page,
// and records the parent of each request. It also serves the operations API on the same server, as
// the registry does.
type fakeRegistry struct {
	v1alpha1.UnimplementedRegistryServiceServer
	longrunningpb.UnimplementedOperationsServer

	parents  []string
	requests []proto.Message
}

func page(token string) (int, string) {
	if token == "" {
		return 0, "1"
	}

	return 1, ""
}

func (f *fakeRegistry) ListRepositories(_ context.Context, r *v1alpha1.ListRepositoriesRequest) (*v1alpha1.ListRepositoriesResponse, error) {
	f.parents = append(f.parents, r.GetParent())
	i, next := page(r.GetPageToken())

	return &v1alpha1.ListRepositoriesResponse{
		Repositories:  []*v1alpha1.Repository{{Name: r.GetParent() + "/repositories/r" + strconv.Itoa(i)}},
		NextPageToken: next,
	}, nil
}

func (f *fakeRegistry) ListImages(_ context.Context, r *v1alpha1.ListImagesRequest) (*v1alpha1.ListImagesResponse, error) {
	f.parents = append(f.parents, r.GetParent())
	i, next := page(r.GetPageToken())

	return &v1alpha1.ListImagesResponse{
		Images:        []*v1alpha1.Image{{Name: r.GetParent() + "/images/i" + strconv.Itoa(i)}},
		NextPageToken: next,
	}, nil
}

func (f *fakeRegistry) ListManifests(_ context.Context, r *v1alpha1.ListManifestsRequest) (*v1alpha1.ListManifestsResponse, error) {
	f.parents = append(f.parents, r.GetParent())
	i, next := page(r.GetPageToken())

	return &v1alpha1.ListManifestsResponse{
		Manifests:     []*v1alpha1.Manifest{{Name: r.GetParent() + "/manifests/sha256:" + strconv.Itoa(i)}},
		NextPageToken: next,
	}, nil
}

func (f *fakeRegistry) GetRepository(_ context.Context, r *v1alpha1.GetRepositoryRequest) (*v1alpha1.Repository, error) {
	f.parents = append(f.parents, r.GetName())

	return &v1alpha1.Repository{Name: r.GetName()}, nil
}

func (f *fakeRegistry) GetImage(_ context.Context, r *v1alpha1.GetImageRequest) (*v1alpha1.Image, error) {
	f.parents = append(f.parents, r.GetName())

	return &v1alpha1.Image{Name: r.GetName()}, nil
}

// GetManifest answers by digest whatever it was asked by, as the service does for a tag.
func (f *fakeRegistry) GetManifest(_ context.Context, r *v1alpha1.GetManifestRequest) (*v1alpha1.Manifest, error) {
	f.parents = append(f.parents, r.GetName())

	return &v1alpha1.Manifest{Name: "projects/acme/regions/nl-ein/repositories/releases/images/app/manifests/sha256:aaa", Digest: "sha256:aaa"}, nil
}

func newTestClient(t *testing.T) (*Client, *fakeRegistry) {
	t.Helper()

	listener := bufconn.Listen(1024 * 1024)
	server := grpc.NewServer()
	fake := &fakeRegistry{}
	v1alpha1.RegisterRegistryServiceServer(server, fake)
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

	client, err := NewClient(context.Background(), "acme", option.WithGRPCConn(conn), option.WithoutAuthentication())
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

func TestPaginateRepositoriesCoversEveryRegionByDefault(t *testing.T) {
	client, fake := newTestClient(t)

	names := collect(t, client.PaginateRepositories())

	if len(names) != 2 || names[1] != "projects/acme/regions/-/repositories/r1" {
		t.Errorf("names = %v, want both pages", names)
	}
	if fake.parents[0] != "projects/acme/regions/-" {
		t.Errorf("parent = %q, want every region", fake.parents[0])
	}

	collect(t, client.PaginateRepositories(WithRegion("nl-ein")))
	if last := fake.parents[len(fake.parents)-1]; last != "projects/acme/regions/nl-ein" {
		t.Errorf("parent = %q, want the region asked for", last)
	}
}

func TestPaginateImagesAndManifestsDefaultToOneRegion(t *testing.T) {
	client, fake := newTestClient(t)

	images := collect(t, client.PaginateImages("releases"))
	manifests := collect(t, client.PaginateManifests("releases", "app", WithRegion("de-fra")))

	if len(images) != 2 || len(manifests) != 2 {
		t.Fatalf("images = %v, manifests = %v", images, manifests)
	}
	if fake.parents[0] != "projects/acme/regions/nl-ein/repositories/releases" {
		t.Errorf("images parent = %q", fake.parents[0])
	}
	if fake.parents[2] != "projects/acme/regions/de-fra/repositories/releases/images/app" {
		t.Errorf("manifests parent = %q", fake.parents[2])
	}
}

func TestGetters(t *testing.T) {
	client, fake := newTestClient(t)
	ctx := context.Background()

	if _, err := client.GetRepository(ctx, "", "releases"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.GetImage(ctx, "de-fra", "releases", "app"); err != nil {
		t.Fatal(err)
	}
	manifest, err := client.GetManifest(ctx, "", "releases", "app", "v1.4.3")
	if err != nil {
		t.Fatal(err)
	}

	want := []string{
		"projects/acme/regions/nl-ein/repositories/releases",
		"projects/acme/regions/de-fra/repositories/releases/images/app",
		"projects/acme/regions/nl-ein/repositories/releases/images/app/manifests/v1.4.3",
	}
	for i, name := range want {
		if fake.parents[i] != name {
			t.Errorf("request %d named %q, want %q", i, fake.parents[i], name)
		}
	}
	if manifest.GetDigest() != "sha256:aaa" {
		t.Errorf("GetManifest by tag = %v", manifest)
	}
}

func TestNames(t *testing.T) {
	client := Client{project: "acme"}

	if got := client.ManifestName("", "releases", "app", "v1.4.3"); got != "projects/acme/regions/nl-ein/repositories/releases/images/app/manifests/v1.4.3" {
		t.Errorf("ManifestName = %q", got)
	}
}
