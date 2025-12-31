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

package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"knative.dev/pkg/apis"
	duckv1 "knative.dev/pkg/apis/duck/v1"
	"knative.dev/pkg/kmeta"
)

// ClusterChartPolicy defines the OCI Helm charts that go through verification
// and the authorities used for verification. This is used to verify Helm charts
// referenced in ArgoCD Application resources.
//
// +genclient
// +genclient:nonNamespaced
// +genreconciler:krshapedlogic=true
// +k8s:deepcopy-gen:interfaces=k8s.io/apimachinery/pkg/runtime.Object
type ClusterChartPolicy struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata"`

	// Spec holds the desired state of the ClusterChartPolicy (from the client).
	Spec ClusterChartPolicySpec `json:"spec"`

	// Status represents the current state of the ClusterChartPolicy.
	// This data may be out of date.
	// +optional
	Status ClusterChartPolicyStatus `json:"status,omitempty"`
}

var (
	_ apis.Validatable   = (*ClusterChartPolicy)(nil)
	_ apis.Defaultable   = (*ClusterChartPolicy)(nil)
	_ kmeta.OwnerRefable = (*ClusterChartPolicy)(nil)
	// Check that the type conforms to the duck Knative Resource shape.
	_ duckv1.KRShaped = (*ClusterChartPolicy)(nil)
)

const (
	// ClusterChartPolicyConditionReady is set when the ClusterChartPolicy has
	// been compiled into the underlying ConfigMap properly.
	ClusterChartPolicyConditionReady = apis.ConditionReady
	// ClusterChartPolicyConditionKeysInlined is set to True when all the Keys
	// have been (Secrets, KMS, etc.) resolved, fetched, validated, and inlined
	// into the compiled representation.
	// In failure cases, the Condition will describe the errors in detail.
	ClusterChartPolicyConditionKeysInlined apis.ConditionType = "KeysInlined"
	// ClusterChartPolicyConditionPoliciesInlined is set to True when all the
	// policies have been resolved, fetched, validated, and inlined into the
	// compiled representation.
	// In failure cases, the Condition will describe the errors in detail.
	ClusterChartPolicyConditionPoliciesInlined apis.ConditionType = "PoliciesInlined"
	// ClusterChartPolicyConditionCMUpdated is set to True when the CCP has been
	// successfully added into the ConfigMap holding all the compiled CCPs.
	// In failure cases, the Condition will describe the errors in detail.
	ClusterChartPolicyConditionCMUpdated apis.ConditionType = "ConfigMapUpdated"
)

// GetGroupVersionKind implements kmeta.OwnerRefable
func (c *ClusterChartPolicy) GetGroupVersionKind() schema.GroupVersionKind {
	return SchemeGroupVersion.WithKind("ClusterChartPolicy")
}

// ClusterChartPolicySpec defines a list of OCI Helm chart patterns that should be verified
type ClusterChartPolicySpec struct {
	// Charts defines the patterns of OCI Helm chart references that should be subject to this policy.
	// Patterns match against the full OCI reference (e.g., "oci://registry.example.com/charts/myapp").
	Charts []ChartPattern `json:"charts"`
	// Authorities defines the rules for discovering and validating signatures.
	// Reuses the same Authority type as ClusterImagePolicy.
	// +optional
	Authorities []Authority `json:"authorities,omitempty"`
	// Policy is an optional policy that can be applied against all the
	// successfully validated Authorities. If no authorities pass, this does
	// not even get evaluated, as the Policy is considered failed.
	// +optional
	Policy *Policy `json:"policy,omitempty"`
	// Mode controls whether a failing policy will be rejected (not admitted),
	// or if errors are converted to Warnings.
	// enforce - Reject (default)
	// warn - allow but warn
	// +optional
	Mode string `json:"mode,omitempty"`
}

// ChartPattern defines a pattern for matching OCI Helm chart references.
// The pattern is matched against the full OCI reference constructed from
// ArgoCD Application spec.source.repoURL and spec.source.chart.
type ChartPattern struct {
	// Glob defines a globbing pattern for matching OCI chart references.
	// Example: "oci://registry.example.com/charts/*"
	Glob string `json:"glob"`
}

// ClusterChartPolicyStatus represents the current state of a
// ClusterChartPolicy.
type ClusterChartPolicyStatus struct {
	// inherits duck/v1 Status, which currently provides:
	// * ObservedGeneration - the 'Generation' of the resource that was last processed by the controller.
	// * Conditions - the latest available observations of a resource's current state.
	duckv1.Status `json:",inline"`
}

// GetStatus retrieves the status of the ClusterChartPolicy.
// Implements the KRShaped interface.
func (c *ClusterChartPolicy) GetStatus() *duckv1.Status {
	return &c.Status.Status
}

// ClusterChartPolicyList is a list of ClusterChartPolicy resources
//
// +k8s:deepcopy-gen:interfaces=k8s.io/apimachinery/pkg/runtime.Object
type ClusterChartPolicyList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata"`

	Items []ClusterChartPolicy `json:"items"`
}
