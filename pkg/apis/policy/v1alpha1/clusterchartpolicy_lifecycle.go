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
	"knative.dev/pkg/apis"
)

var ccpCondSet = apis.NewLivingConditionSet(
	ClusterChartPolicyConditionKeysInlined,
	ClusterChartPolicyConditionPoliciesInlined,
	ClusterChartPolicyConditionCMUpdated,
)

// GetConditionSet retrieves the condition set for this resource.
// Implements the KRShaped interface.
func (*ClusterChartPolicy) GetConditionSet() apis.ConditionSet {
	return ccpCondSet
}

// IsReady returns if the ClusterChartPolicy was compiled successfully to
// ConfigMap.
func (c *ClusterChartPolicy) IsReady() bool {
	cs := c.Status
	return cs.ObservedGeneration == c.Generation &&
		cs.GetCondition(ClusterChartPolicyConditionReady).IsTrue()
}

// IsFailed returns true if the resource has observed
// the latest generation and ready is false.
func (c *ClusterChartPolicy) IsFailed() bool {
	cs := c.Status
	return cs.ObservedGeneration == c.Generation &&
		cs.GetCondition(ClusterChartPolicyConditionReady).IsFalse()
}

// InitializeConditions sets the initial values to the conditions.
func (cs *ClusterChartPolicyStatus) InitializeConditions() {
	ccpCondSet.Manage(cs).InitializeConditions()
}

// MarkInlineKeysFailed surfaces a failure that we were unable to inline
// the keys (from secrets or from KMS).
func (cs *ClusterChartPolicyStatus) MarkInlineKeysFailed(msg string) {
	ccpCondSet.Manage(cs).MarkFalse(ClusterChartPolicyConditionKeysInlined, "InliningKeysFailed", msg)
}

// MarkInlineKeysOk marks the status saying that the inlining of the keys
// had no errors.
func (cs *ClusterChartPolicyStatus) MarkInlineKeysOk() {
	ccpCondSet.Manage(cs).MarkTrue(ClusterChartPolicyConditionKeysInlined)
}

// MarkInlinePoliciesFailed surfaces a failure that we were unable to inline
// the policies, either from ConfigMap or from URL.
func (cs *ClusterChartPolicyStatus) MarkInlinePoliciesFailed(msg string) {
	ccpCondSet.Manage(cs).MarkFalse(ClusterChartPolicyConditionPoliciesInlined, "InliningPoliciesFailed", msg)
}

// MarkInlinePoliciesOk marks the status saying that the inlining of the
// policies had no errors.
func (cs *ClusterChartPolicyStatus) MarkInlinePoliciesOk() {
	ccpCondSet.Manage(cs).MarkTrue(ClusterChartPolicyConditionPoliciesInlined)
}

// MarkCMUpdateFailed surfaces a failure that we were unable to reflect the
// CCP into the compiled ConfigMap.
func (cs *ClusterChartPolicyStatus) MarkCMUpdateFailed(msg string) {
	ccpCondSet.Manage(cs).MarkFalse(ClusterChartPolicyConditionCMUpdated, "UpdatingConfigMap", msg)
}

// MarkCMUpdatedOK marks the status saying that the ConfigMap has been updated.
func (cs *ClusterChartPolicyStatus) MarkCMUpdatedOK() {
	ccpCondSet.Manage(cs).MarkTrue(ClusterChartPolicyConditionCMUpdated)
}
