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

package config

import (
	"errors"
	"fmt"
	"strings"

	"github.com/sigstore/policy-controller/pkg/apis/glob"
	webhookccp "github.com/sigstore/policy-controller/pkg/webhook/clusterchartpolicy"
	corev1 "k8s.io/api/core/v1"
)

const (
	// ChartPoliciesConfigName is the name of ConfigMap created by the
	// reconciler and consumed by the admission webhook for chart policies.
	ChartPoliciesConfigName = "config-chart-policies"
)

type ChartPolicyConfig struct {
	// This is the list of ChartPolicies that an admission controller uses
	// to make policy decisions for OCI Helm charts.
	Policies map[string]webhookccp.ClusterChartPolicy
}

// NewChartPoliciesConfigFromMap creates a ChartPolicyConfig from the supplied Map
func NewChartPoliciesConfigFromMap(data map[string]string) (*ChartPolicyConfig, error) {
	ret := &ChartPolicyConfig{Policies: make(map[string]webhookccp.ClusterChartPolicy, len(data))}
	for k, v := range data {
		if k == "_example" {
			continue
		}
		if v == "" {
			return nil, fmt.Errorf("configmap has an entry %q but no value", k)
		}
		clusterChartPolicy := &webhookccp.ClusterChartPolicy{}

		if err := parseEntry(v, clusterChartPolicy); err != nil {
			return nil, fmt.Errorf("failed to parse the entry %q : %q : %w", k, v, err)
		}
		ret.Policies[k] = *clusterChartPolicy
	}
	return ret, nil
}

// NewChartPoliciesConfigFromConfigMap creates a ChartPolicyConfig from the supplied ConfigMap
func NewChartPoliciesConfigFromConfigMap(config *corev1.ConfigMap) (*ChartPolicyConfig, error) {
	return NewChartPoliciesConfigFromMap(config.Data)
}

// GetMatchingPolicies returns all matching Policies for the given OCI chart reference.
// The chartRef should be in the format "oci://registry/path/chart:version" or similar.
// Returned map contains the name of the CCP as the key, and a normalized
// ClusterChartPolicy for it.
func (p *ChartPolicyConfig) GetMatchingPolicies(chartRef string) (map[string]webhookccp.ClusterChartPolicy, error) {
	if p == nil {
		return nil, errors.New("config is nil")
	}

	var lastError error
	ret := make(map[string]webhookccp.ClusterChartPolicy)

	for k, v := range p.Policies {
		for _, pattern := range v.Charts {
			if pattern.Glob != "" {
				// Strip oci:// prefix from both pattern and chartRef for matching
				patternToMatch := strings.TrimPrefix(pattern.Glob, "oci://")
				refToMatch := strings.TrimPrefix(chartRef, "oci://")

				if matched, err := glob.Match(patternToMatch, refToMatch); err != nil {
					lastError = err
				} else if matched {
					ret[k] = v
				}
			}
		}
	}
	return ret, lastError
}
