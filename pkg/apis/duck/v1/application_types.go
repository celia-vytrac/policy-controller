//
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

package v1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"knative.dev/pkg/apis"
	"knative.dev/pkg/apis/duck"
)

// +genduck
// +k8s:deepcopy-gen:interfaces=k8s.io/apimachinery/pkg/runtime.Object

// Application is a duck type for ArgoCD Application resources.
// It captures the minimal fields needed to validate OCI Helm chart signatures.
type Application struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec ApplicationSpec `json:"spec,omitempty"`
}

// ApplicationSpec is the specification for an ArgoCD Application.
type ApplicationSpec struct {
	// Source contains the source configuration for single-source applications
	Source *ApplicationSource `json:"source,omitempty"`
	// Sources contains multiple source configurations for multi-source applications
	Sources []ApplicationSource `json:"sources,omitempty"`
}

// ApplicationSource contains information about the source of an application
type ApplicationSource struct {
	// RepoURL is the URL of the repository
	RepoURL string `json:"repoURL,omitempty"`
	// Chart is the Helm chart name (for Helm chart sources)
	Chart string `json:"chart,omitempty"`
	// TargetRevision is the revision to sync to
	TargetRevision string `json:"targetRevision,omitempty"`
}

var (
	_ apis.Validatable   = (*Application)(nil)
	_ duck.Populatable   = (*Application)(nil)
	_ duck.Implementable = (*Application)(nil)
	_ apis.Listable      = (*Application)(nil)
)

// GetFullType implements duck.Implementable
func (*Application) GetFullType() duck.Populatable {
	return &Application{}
}

// Populate implements duck.Populatable
func (a *Application) Populate() {
	a.Spec = ApplicationSpec{
		Source: &ApplicationSource{
			RepoURL:        "oci://registry.example.com/charts",
			Chart:          "my-chart",
			TargetRevision: "1.0.0",
		},
	}
}

// GetListType implements apis.Listable
func (*Application) GetListType() runtime.Object {
	return &ApplicationList{}
}

// GetSources returns all sources from the Application spec.
// For single-source apps, it returns a slice with just the source.
// For multi-source apps, it returns the sources slice.
func (a *Application) GetSources() []ApplicationSource {
	if a.Spec.Source != nil {
		return []ApplicationSource{*a.Spec.Source}
	}
	return a.Spec.Sources
}

// +k8s:deepcopy-gen:interfaces=k8s.io/apimachinery/pkg/runtime.Object

// ApplicationList is a list of Application resources
type ApplicationList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata"`

	Items []Application `json:"items"`
}
