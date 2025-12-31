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

package testing

import (
	"context"
	"time"

	"github.com/sigstore/policy-controller/pkg/apis/policy/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

const ccpFinalizerName = "clusterchartpolicies.policy.sigstore.dev"

// ClusterChartPolicyOption enables further configuration of a ClusterChartPolicy.
type ClusterChartPolicyOption func(*v1alpha1.ClusterChartPolicy)

// NewClusterChartPolicy creates a ClusterChartPolicy with ClusterChartPolicyOptions.
func NewClusterChartPolicy(name string, o ...ClusterChartPolicyOption) *v1alpha1.ClusterChartPolicy {
	ccp := &v1alpha1.ClusterChartPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:       name,
			Generation: 1,
		},
	}
	for _, opt := range o {
		opt(ccp)
	}
	ccp.SetDefaults(context.Background())
	return ccp
}

func WithCCPUID(uid string) ClusterChartPolicyOption {
	return func(ccp *v1alpha1.ClusterChartPolicy) {
		ccp.UID = types.UID(uid)
	}
}

func WithCCPResourceVersion(resourceVersion string) ClusterChartPolicyOption {
	return func(ccp *v1alpha1.ClusterChartPolicy) {
		ccp.ResourceVersion = resourceVersion
	}
}

func WithClusterChartPolicyDeletionTimestamp(ccp *v1alpha1.ClusterChartPolicy) {
	t := metav1.NewTime(time.Unix(1e9, 0))
	ccp.SetDeletionTimestamp(&t)
}

func WithChartPattern(cp v1alpha1.ChartPattern) ClusterChartPolicyOption {
	return func(ccp *v1alpha1.ClusterChartPolicy) {
		ccp.Spec.Charts = append(ccp.Spec.Charts, cp)
	}
}

func WithCCPAuthority(a v1alpha1.Authority) ClusterChartPolicyOption {
	return func(ccp *v1alpha1.ClusterChartPolicy) {
		ccp.Spec.Authorities = append(ccp.Spec.Authorities, a)
	}
}

func WithCCPPolicy(p *v1alpha1.Policy) ClusterChartPolicyOption {
	return func(ccp *v1alpha1.ClusterChartPolicy) {
		ccp.Spec.Policy = p
	}
}

func WithCCPMode(m string) ClusterChartPolicyOption {
	return func(ccp *v1alpha1.ClusterChartPolicy) {
		ccp.Spec.Mode = m
	}
}

func WithCCPFinalizer(ccp *v1alpha1.ClusterChartPolicy) {
	ccp.Finalizers = []string{ccpFinalizerName}
}

func WithCCPInitConditions(ccp *v1alpha1.ClusterChartPolicy) {
	ccp.Status.InitializeConditions()
}

func WithCCPObservedGeneration(gen int64) ClusterChartPolicyOption {
	return func(ccp *v1alpha1.ClusterChartPolicy) {
		ccp.Status.ObservedGeneration = gen
	}
}

func MarkCCPReady(ccp *v1alpha1.ClusterChartPolicy) {
	WithCCPInitConditions(ccp)
	ccp.Status.MarkInlineKeysOk()
	ccp.Status.MarkInlinePoliciesOk()
	ccp.Status.MarkCMUpdatedOK()
	ccp.Status.ObservedGeneration = ccp.Generation
}

func WithCCPMarkInlineKeysOk(ccp *v1alpha1.ClusterChartPolicy) {
	ccp.Status.MarkInlineKeysOk()
}

func WithCCPMarkInlineKeysFailed(msg string) ClusterChartPolicyOption {
	return func(ccp *v1alpha1.ClusterChartPolicy) {
		ccp.Status.MarkInlineKeysFailed(msg)
	}
}

func WithCCPMarkInlinePoliciesOk(ccp *v1alpha1.ClusterChartPolicy) {
	ccp.Status.MarkInlinePoliciesOk()
}

func WithCCPMarkInlinePoliciesFailed(msg string) ClusterChartPolicyOption {
	return func(ccp *v1alpha1.ClusterChartPolicy) {
		ccp.Status.MarkInlinePoliciesFailed(msg)
	}
}

func WithCCPMarkCMUpdateFailed(msg string) ClusterChartPolicyOption {
	return func(ccp *v1alpha1.ClusterChartPolicy) {
		ccp.Status.MarkCMUpdateFailed(msg)
	}
}
