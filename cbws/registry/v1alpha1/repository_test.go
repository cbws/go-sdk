package v1alpha1

import (
	"context"
	"testing"

	"go.cbws.cloud/api/registry/v1alpha1"

	"cloud.google.com/go/longrunning/autogen/longrunningpb"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

// done is the finished operation the fake answers every change with, as the service returns its
// changes already done.
var done = &longrunningpb.Operation{Name: "operations/7f3c", Done: true}

// CreateRepository also records the Idempotency-Key it was sent.
func (f *fakeRegistry) CreateRepository(ctx context.Context, r *v1alpha1.CreateRepositoryRequest) (*longrunningpb.Operation, error) {
	f.requests = append(f.requests, r)
	md, _ := metadata.FromIncomingContext(ctx)
	f.parents = append(f.parents, md.Get("idempotency-key")...)

	return done, nil
}

func (f *fakeRegistry) UpdateRepository(_ context.Context, r *v1alpha1.UpdateRepositoryRequest) (*longrunningpb.Operation, error) {
	f.requests = append(f.requests, r)

	return done, nil
}

func (f *fakeRegistry) DeleteRepository(_ context.Context, r *v1alpha1.DeleteRepositoryRequest) (*longrunningpb.Operation, error) {
	f.requests = append(f.requests, r)

	return done, nil
}

func (f *fakeRegistry) GetOperation(_ context.Context, r *longrunningpb.GetOperationRequest) (*longrunningpb.Operation, error) {
	f.requests = append(f.requests, r)

	return &longrunningpb.Operation{Name: r.GetName(), Done: true}, nil
}

func TestRepositoryChanges(t *testing.T) {
	client, fake := newTestClient(t)
	ctx := context.Background()

	keyed := metadata.AppendToOutgoingContext(ctx, "Idempotency-Key", "0b6f")
	if _, err := client.CreateRepository(keyed, "", "releases", &v1alpha1.Repository{Description: "Release images"}); err != nil {
		t.Fatal(err)
	}
	if len(fake.parents) != 1 || fake.parents[0] != "0b6f" {
		t.Errorf("Idempotency-Key received = %v, want the caller's", fake.parents)
	}
	if _, err := client.CreateRepository(ctx, "de-fra", "scratch", nil); err != nil {
		t.Fatal(err)
	}
	changes := &v1alpha1.Repository{Labels: map[string]string{"team": "core"}, Etag: "W/\"3\""}
	if _, err := client.UpdateRepository(ctx, "", "releases", changes, "labels"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.UpdateRepository(ctx, "", "releases", &v1alpha1.Repository{Description: "Images"}); err != nil {
		t.Fatal(err)
	}
	op, err := client.DeleteRepository(ctx, "", "releases", "W/\"4\"")
	if err != nil {
		t.Fatal(err)
	}

	want := []proto.Message{
		&v1alpha1.CreateRepositoryRequest{
			Parent:       "projects/acme/regions/nl-ein",
			RepositoryId: "releases",
			Repository:   &v1alpha1.Repository{Description: "Release images"},
		},
		&v1alpha1.CreateRepositoryRequest{
			Parent:       "projects/acme/regions/de-fra",
			RepositoryId: "scratch",
			Repository:   &v1alpha1.Repository{},
		},
		&v1alpha1.UpdateRepositoryRequest{
			Repository: &v1alpha1.Repository{
				Name:   "projects/acme/regions/nl-ein/repositories/releases",
				Labels: map[string]string{"team": "core"},
				Etag:   "W/\"3\"",
			},
			UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"labels"}},
		},
		&v1alpha1.UpdateRepositoryRequest{
			Repository: &v1alpha1.Repository{
				Name:        "projects/acme/regions/nl-ein/repositories/releases",
				Description: "Images",
			},
		},
		&v1alpha1.DeleteRepositoryRequest{
			Name: "projects/acme/regions/nl-ein/repositories/releases",
			Etag: "W/\"4\"",
		},
	}
	if len(fake.requests) != len(want) {
		t.Fatalf("sent %d requests, want %d", len(fake.requests), len(want))
	}
	for i := range want {
		if !proto.Equal(fake.requests[i], want[i]) {
			t.Errorf("request %d = %v, want %v", i, fake.requests[i], want[i])
		}
	}
	if changes.GetName() != "" {
		t.Errorf("UpdateRepository named the caller's changes %q, want them left as they were", changes.GetName())
	}
	if !op.GetDone() || op.GetName() != done.GetName() {
		t.Errorf("DeleteRepository returned %v, want the service's operation", op)
	}
}

func TestLongrunningReachesTheRegistry(t *testing.T) {
	client, fake := newTestClient(t)

	op, err := client.Longrunning().GetOperation(context.Background(), &longrunningpb.GetOperationRequest{Name: "operations/7f3c"})
	if err != nil {
		t.Fatal(err)
	}
	if op.GetName() != "operations/7f3c" || len(fake.requests) != 1 {
		t.Errorf("GetOperation = %v, requests = %v", op, fake.requests)
	}
}
