package helm

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	k8syaml "k8s.io/apimachinery/pkg/util/yaml"
)

// TestCRDChartKeepsCRDs verifies Helm leaves the CRDs in place when the release is uninstalled or stops rendering
// them, since deleting a CRD deletes every resource of its kind.
func TestCRDChartKeepsCRDs(t *testing.T) {
	t.Parallel()
	rendered, err := helmCommand(t, "template", "agentgateway-crds", filepath.Join("..", "..", "install", "helm", "agentgateway-crds")).Output()
	require.NoError(t, err)

	crds := decodeCRDs(t, rendered)
	require.NotEmpty(t, crds)
	for _, crd := range crds {
		require.Equal(t, "keep", crd.Annotations["helm.sh/resource-policy"], crd.Name)
	}
}

// TestCRDManifestMatchesChart verifies the bundled CRD manifest published for installs that skip Helm holds the
// same CRDs as the chart.
func TestCRDManifestMatchesChart(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	out, err := exec.Command("make", "-C", filepath.Join("..", ".."), "package-agentgateway-crd-manifest", "TEST_ASSET_DIR="+dir).CombinedOutput() //nolint:gosec // G204: arguments are controlled by the test
	require.NoError(t, err, string(out))
	manifest, err := os.ReadFile(filepath.Join(dir, "agentgateway-crds.yaml")) //nolint:gosec // G304: path is built by the test
	require.NoError(t, err)

	files, err := filepath.Glob(filepath.Join("..", "..", "install", "helm", "agentgateway-crds", "files", "crds", "*.yaml"))
	require.NoError(t, err)
	var want []apiextensionsv1.CustomResourceDefinition
	for _, file := range files {
		data, err := os.ReadFile(file) //nolint:gosec // G304: path is built by the test
		require.NoError(t, err)
		want = append(want, decodeCRDs(t, data)...)
	}
	require.NotEmpty(t, want)
	require.Equal(t, want, decodeCRDs(t, manifest))
}

func decodeCRDs(t *testing.T, data []byte) []apiextensionsv1.CustomResourceDefinition {
	t.Helper()
	decoder := k8syaml.NewYAMLOrJSONDecoder(bytes.NewReader(data), 4096)
	var crds []apiextensionsv1.CustomResourceDefinition
	for {
		var crd apiextensionsv1.CustomResourceDefinition
		err := decoder.Decode(&crd)
		if errors.Is(err, io.EOF) {
			return crds
		}
		require.NoError(t, err)
		if crd.Name == "" {
			continue
		}
		require.Equal(t, "CustomResourceDefinition", crd.Kind)
		crds = append(crds, crd)
	}
}
