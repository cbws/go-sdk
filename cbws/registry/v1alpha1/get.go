package v1alpha1

import (
	"context"

	"go.cbws.cloud/api/registry/v1alpha1"
)

// GetRepository reads one repository of the client's project. An empty region is DefaultRegion.
func (c Client) GetRepository(ctx context.Context, region, repository string) (*v1alpha1.Repository, error) {
	return c.client.GetRepository(ctx, &v1alpha1.GetRepositoryRequest{
		Name: c.RepositoryName(region, repository),
	})
}

// GetImage reads one image of the client's project. An empty region is DefaultRegion.
func (c Client) GetImage(ctx context.Context, region, repository, image string) (*v1alpha1.Image, error) {
	return c.client.GetImage(ctx, &v1alpha1.GetImageRequest{
		Name: c.ImageName(region, repository, image),
	})
}

// GetManifest reads one manifest of the client's project by a digest, such as sha256:39e9...4819,
// or by a tag, such as v1.4.3, which reads the manifest the tag points at now. Either way the
// manifest returned is named by its digest. An empty region is DefaultRegion.
func (c Client) GetManifest(ctx context.Context, region, repository, image, reference string) (*v1alpha1.Manifest, error) {
	return c.client.GetManifest(ctx, &v1alpha1.GetManifestRequest{
		Name: c.ManifestName(region, repository, image, reference),
	})
}
