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
	"context"
	"strings"

	"github.com/sigstore/policy-controller/pkg/apis/policy/common"
	policycontrollerconfig "github.com/sigstore/policy-controller/pkg/config"
	"knative.dev/pkg/apis"
)

// Validate implements apis.Validatable
func (c *ClusterChartPolicy) Validate(ctx context.Context) *apis.FieldError {
	// If we're doing status updates, do not validate the spec.
	if apis.IsInStatusUpdate(ctx) {
		return nil
	}
	return c.Spec.Validate(ctx).ViaField("spec")
}

func (spec *ClusterChartPolicySpec) Validate(ctx context.Context) (errors *apis.FieldError) {
	// Check what the configuration is and act accordingly.
	pcConfig := policycontrollerconfig.FromContextOrDefaults(ctx)

	if len(spec.Charts) == 0 {
		errors = errors.Also(apis.ErrMissingField("charts"))
	}
	for i, chart := range spec.Charts {
		errors = errors.Also(chart.Validate(ctx).ViaFieldIndex("charts", i))
	}
	if len(spec.Authorities) == 0 && pcConfig.FailOnEmptyAuthorities {
		errors = errors.Also(apis.ErrMissingField("authorities"))
	}
	for i, authority := range spec.Authorities {
		errors = errors.Also(authority.Validate(ctx).ViaFieldIndex("authorities", i))
	}
	if spec.Mode != "" && !common.ValidModes.Has(spec.Mode) {
		errors = errors.Also(apis.ErrInvalidValue(spec.Mode, "mode", "unsupported mode"))
	}
	// Note that we're within Spec here so that we can validate that the policy
	// FetchConfigFile is only set within Spec.Policy.
	errors = errors.Also(spec.Policy.Validate(apis.WithinSpec(ctx)))
	return
}

func (chart *ChartPattern) Validate(_ context.Context) *apis.FieldError {
	if chart.Glob == "" {
		return apis.ErrMissingField("glob")
	}
	// Validate that the glob pattern is for OCI references
	if !strings.HasPrefix(chart.Glob, "oci://") {
		return apis.ErrInvalidValue(chart.Glob, "glob", "chart glob must start with 'oci://'")
	}
	// Validate the glob pattern itself (strip oci:// prefix for glob validation)
	globPattern := strings.TrimPrefix(chart.Glob, "oci://")
	return ValidateGlob(globPattern).ViaField("glob")
}
