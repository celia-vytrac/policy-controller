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

package clusterchartpolicy

import (
	"github.com/sigstore/policy-controller/pkg/apis/policy/v1alpha1"
	webhookcip "github.com/sigstore/policy-controller/pkg/webhook/clusterimagepolicy"
	"k8s.io/apimachinery/pkg/types"
	"knative.dev/pkg/ptr"
)

// Authority is a type alias to reuse the clusterimagepolicy Authority type.
// This allows callers to use webhookccp.Authority without importing both packages.
type Authority = webhookcip.Authority

// ClusterChartPolicy defines the OCI Helm charts that go through verification
// and the authorities used for verification.
// This is the internal representation of the external v1alpha1.ClusterChartPolicy.
type ClusterChartPolicy struct {
	// UID of the CCP so we can tell if they've been deleted/recreated
	UID types.UID `json:"uid,inline"`
	// ResourceVersion can be used to know if the CCP has been modified
	ResourceVersion string `json:"resourceVersion"`

	Charts      []v1alpha1.ChartPattern `json:"charts"`
	Authorities []webhookcip.Authority  `json:"authorities"`
	// Policy is an optional policy used to evaluate the results of valid
	// Authorities. Will not get evaluated unless at least one Authority
	// succeeds.
	Policy *webhookcip.AttestationPolicy `json:"policy,omitempty"`
	// Mode controls whether a failing policy will be rejected (not admitted),
	// or if errors are converted to Warnings.
	// enforce - Reject (default)
	// warn - allow but warn
	// +optional
	Mode string `json:"mode,omitempty"`
}

func ConvertClusterChartPolicyV1alpha1ToWebhook(in *v1alpha1.ClusterChartPolicy) *ClusterChartPolicy {
	copyIn := in.DeepCopy()

	outAuthorities := make([]webhookcip.Authority, 0)
	for _, authority := range copyIn.Spec.Authorities {
		outAuthority := convertAuthorityV1Alpha1ToWebhook(authority)
		outAuthorities = append(outAuthorities, *outAuthority)
	}

	// If there's a ClusterChartPolicy level AttestationPolicy, convert it here.
	var ccpAttestationPolicy *webhookcip.AttestationPolicy
	if in.Spec.Policy != nil {
		ccpAttestationPolicy = &webhookcip.AttestationPolicy{
			Type: in.Spec.Policy.Type,
			Data: in.Spec.Policy.Data,
		}
		if in.Spec.Policy.FetchConfigFile != nil {
			ccpAttestationPolicy.FetchConfigFile = ptr.Bool(*in.Spec.Policy.FetchConfigFile)
		}
		if in.Spec.Policy.IncludeSpec != nil {
			ccpAttestationPolicy.IncludeSpec = ptr.Bool(*in.Spec.Policy.IncludeSpec)
		}
		if in.Spec.Policy.IncludeObjectMeta != nil {
			ccpAttestationPolicy.IncludeObjectMeta = ptr.Bool(*in.Spec.Policy.IncludeObjectMeta)
		}
		if in.Spec.Policy.IncludeTypeMeta != nil {
			ccpAttestationPolicy.IncludeTypeMeta = ptr.Bool(*in.Spec.Policy.IncludeTypeMeta)
		}
	}
	return &ClusterChartPolicy{
		UID:             copyIn.UID,
		ResourceVersion: copyIn.ResourceVersion,
		Charts:          copyIn.Spec.Charts,
		Authorities:     outAuthorities,
		Policy:          ccpAttestationPolicy,
		Mode:            in.Spec.Mode,
	}
}

func convertAuthorityV1Alpha1ToWebhook(in v1alpha1.Authority) *webhookcip.Authority {
	keyRef := convertKeyRefV1Alpha1ToWebhook(in.Key)
	keylessRef := convertKeylessRefV1Alpha1ToWebhook(in.Keyless)
	staticRef := convertStaticRefV1Alpha1ToWebhook(in.Static)
	attestations := convertAttestationsV1Alpha1ToWebhook(in.Attestations)
	rfc3161Timestamp := convertRFC3161TimestampV1Alpha1ToWebhook(in.RFC3161Timestamp)

	return &webhookcip.Authority{
		Name:             in.Name,
		Key:              keyRef,
		Keyless:          keylessRef,
		Static:           staticRef,
		Sources:          in.Sources,
		CTLog:            in.CTLog,
		RFC3161Timestamp: rfc3161Timestamp,
		Attestations:     attestations,
		SignatureFormat:  in.SignatureFormat,
	}
}

func convertRFC3161TimestampV1Alpha1ToWebhook(in *v1alpha1.RFC3161Timestamp) *webhookcip.RFC3161Timestamp {
	if in == nil {
		return nil
	}

	return &webhookcip.RFC3161Timestamp{
		TrustRootRef: in.TrustRootRef,
	}
}

func convertAttestationsV1Alpha1ToWebhook(in []v1alpha1.Attestation) []webhookcip.AttestationPolicy {
	ret := []webhookcip.AttestationPolicy{}
	for _, inAtt := range in {
		outAtt := webhookcip.AttestationPolicy{
			Name:          inAtt.Name,
			PredicateType: inAtt.PredicateType,
		}
		if inAtt.Policy != nil {
			outAtt.Type = inAtt.Policy.Type
			outAtt.Data = inAtt.Policy.Data
			if inAtt.Policy.FetchConfigFile != nil {
				outAtt.FetchConfigFile = ptr.Bool(*inAtt.Policy.FetchConfigFile)
			}
			if inAtt.Policy.IncludeSpec != nil {
				outAtt.IncludeSpec = ptr.Bool(*inAtt.Policy.IncludeSpec)
			}
			if inAtt.Policy.IncludeObjectMeta != nil {
				outAtt.IncludeObjectMeta = ptr.Bool(*inAtt.Policy.IncludeObjectMeta)
			}
			if inAtt.Policy.IncludeTypeMeta != nil {
				outAtt.IncludeTypeMeta = ptr.Bool(*inAtt.Policy.IncludeTypeMeta)
			}
		}
		ret = append(ret, outAtt)
	}
	return ret
}

func convertKeyRefV1Alpha1ToWebhook(in *v1alpha1.KeyRef) *webhookcip.KeyRef {
	if in == nil {
		return nil
	}

	return &webhookcip.KeyRef{
		Data:          in.Data,
		HashAlgorithm: in.HashAlgorithm,
	}
}

func convertKeylessRefV1Alpha1ToWebhook(in *v1alpha1.KeylessRef) *webhookcip.KeylessRef {
	if in == nil {
		return nil
	}

	CACertRef := convertKeyRefV1Alpha1ToWebhook(in.CACert)

	return &webhookcip.KeylessRef{
		URL:               in.URL,
		Identities:        in.Identities,
		CACert:            CACertRef,
		TrustRootRef:      in.TrustRootRef,
		InsecureIgnoreSCT: in.InsecureIgnoreSCT,
	}
}

func convertStaticRefV1Alpha1ToWebhook(in *v1alpha1.StaticRef) *webhookcip.StaticRef {
	if in == nil {
		return nil
	}

	return &webhookcip.StaticRef{
		Action:  in.Action,
		Message: in.Message,
	}
}
