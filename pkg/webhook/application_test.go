// Copyright 2025 The Sigstore Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package webhook

import (
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

func TestExtractSources(t *testing.T) {
	tests := []struct {
		name        string
		app         *unstructured.Unstructured
		wantSources int
		wantErr     bool
	}{{
		name: "single source with OCI chart",
		app: &unstructured.Unstructured{
			Object: map[string]interface{}{
				"apiVersion": "argoproj.io/v1alpha1",
				"kind":       "Application",
				"metadata": map[string]interface{}{
					"name":      "test-app",
					"namespace": "argocd",
				},
				"spec": map[string]interface{}{
					"source": map[string]interface{}{
						"repoURL":        "oci://ghcr.io/example",
						"chart":          "mychart",
						"targetRevision": "1.0.0",
					},
				},
			},
		},
		wantSources: 1,
	}, {
		name: "single source with git repo (no chart)",
		app: &unstructured.Unstructured{
			Object: map[string]interface{}{
				"apiVersion": "argoproj.io/v1alpha1",
				"kind":       "Application",
				"metadata": map[string]interface{}{
					"name":      "test-app",
					"namespace": "argocd",
				},
				"spec": map[string]interface{}{
					"source": map[string]interface{}{
						"repoURL":        "https://github.com/example/repo",
						"path":           "manifests",
						"targetRevision": "main",
					},
				},
			},
		},
		wantSources: 1,
	}, {
		name: "multi-source application",
		app: &unstructured.Unstructured{
			Object: map[string]interface{}{
				"apiVersion": "argoproj.io/v1alpha1",
				"kind":       "Application",
				"metadata": map[string]interface{}{
					"name":      "test-app",
					"namespace": "argocd",
				},
				"spec": map[string]interface{}{
					"sources": []interface{}{
						map[string]interface{}{
							"repoURL":        "oci://ghcr.io/example",
							"chart":          "chart1",
							"targetRevision": "1.0.0",
						},
						map[string]interface{}{
							"repoURL":        "oci://ghcr.io/example",
							"chart":          "chart2",
							"targetRevision": "2.0.0",
						},
					},
				},
			},
		},
		wantSources: 2,
	}, {
		name: "both source and sources",
		app: &unstructured.Unstructured{
			Object: map[string]interface{}{
				"apiVersion": "argoproj.io/v1alpha1",
				"kind":       "Application",
				"metadata": map[string]interface{}{
					"name":      "test-app",
					"namespace": "argocd",
				},
				"spec": map[string]interface{}{
					"source": map[string]interface{}{
						"repoURL":        "oci://ghcr.io/example",
						"chart":          "chart0",
						"targetRevision": "0.1.0",
					},
					"sources": []interface{}{
						map[string]interface{}{
							"repoURL":        "oci://ghcr.io/example",
							"chart":          "chart1",
							"targetRevision": "1.0.0",
						},
					},
				},
			},
		},
		wantSources: 2,
	}, {
		name: "invalid spec",
		app: &unstructured.Unstructured{
			Object: map[string]interface{}{
				"apiVersion": "argoproj.io/v1alpha1",
				"kind":       "Application",
				"metadata": map[string]interface{}{
					"name": "test-app",
				},
			},
		},
		wantErr: true,
	}}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sources, err := extractSources(tc.app)
			if tc.wantErr {
				if err == nil {
					t.Error("expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(sources) != tc.wantSources {
				t.Errorf("got %d sources, want %d", len(sources), tc.wantSources)
			}
		})
	}
}

func TestBuildChartRef(t *testing.T) {
	tests := []struct {
		name string
		src  ApplicationSource
		want string
	}{{
		name: "basic OCI chart with tag",
		src: ApplicationSource{
			RepoURL:        "oci://ghcr.io/example",
			Chart:          "mychart",
			TargetRevision: "1.0.0",
		},
		want: "oci://ghcr.io/example/mychart:1.0.0",
	}, {
		name: "OCI chart with digest",
		src: ApplicationSource{
			RepoURL:        "oci://ghcr.io/example",
			Chart:          "mychart",
			TargetRevision: "sha256:abc123",
		},
		want: "oci://ghcr.io/example/mychart@sha256:abc123",
	}, {
		name: "OCI chart without version",
		src: ApplicationSource{
			RepoURL: "oci://ghcr.io/example",
			Chart:   "mychart",
		},
		want: "oci://ghcr.io/example/mychart",
	}, {
		name: "nested registry path",
		src: ApplicationSource{
			RepoURL:        "oci://us-west4-docker.pkg.dev/myproject/myrepo",
			Chart:          "mychart",
			TargetRevision: "v1.2.3",
		},
		want: "oci://us-west4-docker.pkg.dev/myproject/myrepo/mychart:v1.2.3",
	}}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := buildChartRef(tc.src)
			if got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestParseSource(t *testing.T) {
	tests := []struct {
		name   string
		source map[string]interface{}
		want   ApplicationSource
	}{{
		name: "complete source",
		source: map[string]interface{}{
			"repoURL":        "oci://ghcr.io/example",
			"chart":          "mychart",
			"targetRevision": "1.0.0",
		},
		want: ApplicationSource{
			RepoURL:        "oci://ghcr.io/example",
			Chart:          "mychart",
			TargetRevision: "1.0.0",
		},
	}, {
		name: "missing chart",
		source: map[string]interface{}{
			"repoURL":        "https://github.com/example/repo",
			"path":           "manifests",
			"targetRevision": "main",
		},
		want: ApplicationSource{
			RepoURL:        "https://github.com/example/repo",
			Chart:          "",
			TargetRevision: "main",
		},
	}, {
		name: "missing targetRevision",
		source: map[string]interface{}{
			"repoURL": "oci://ghcr.io/example",
			"chart":   "mychart",
		},
		want: ApplicationSource{
			RepoURL:        "oci://ghcr.io/example",
			Chart:          "mychart",
			TargetRevision: "",
		},
	}, {
		name:   "empty source",
		source: map[string]interface{}{},
		want: ApplicationSource{
			RepoURL:        "",
			Chart:          "",
			TargetRevision: "",
		},
	}}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := parseSource(tc.source)
			if got != tc.want {
				t.Errorf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestGetString(t *testing.T) {
	tests := []struct {
		name string
		m    map[string]interface{}
		key  string
		want string
	}{{
		name: "key exists",
		m:    map[string]interface{}{"foo": "bar"},
		key:  "foo",
		want: "bar",
	}, {
		name: "key does not exist",
		m:    map[string]interface{}{"foo": "bar"},
		key:  "baz",
		want: "",
	}, {
		name: "key exists but not string",
		m:    map[string]interface{}{"foo": 123},
		key:  "foo",
		want: "",
	}, {
		name: "nil map",
		m:    nil,
		key:  "foo",
		want: "",
	}}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := getString(tc.m, tc.key)
			if got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}
