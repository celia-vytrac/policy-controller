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
	"context"
	"fmt"
	"strings"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/authn/k8schain"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/google"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	ociremote "github.com/sigstore/cosign/v2/pkg/oci/remote"
	"github.com/sigstore/policy-controller/pkg/apis/config"
	argoduckv1 "github.com/sigstore/policy-controller/pkg/apis/duck/v1"
	policycontrollerconfig "github.com/sigstore/policy-controller/pkg/config"
	webhookccp "github.com/sigstore/policy-controller/pkg/webhook/clusterchartpolicy"
	webhookcip "github.com/sigstore/policy-controller/pkg/webhook/clusterimagepolicy"
	"github.com/sigstore/policy-controller/pkg/webhook/registryauth"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"knative.dev/pkg/apis"
	kubeclient "knative.dev/pkg/client/injection/kube/client"
	"knative.dev/pkg/logging"
)

// ApplicationSource represents a source from an ArgoCD Application spec
type ApplicationSource struct {
	RepoURL        string
	Chart          string
	TargetRevision string
}

// ValidateApplication validates OCI Helm chart signatures on ArgoCD Application resources.
// It extracts chart references from the Application spec and verifies them against
// ClusterChartPolicy policies.
func (v *Validator) ValidateApplication(ctx context.Context, app *unstructured.Unstructured) *apis.FieldError {
	logger := logging.FromContext(ctx)

	// Extract sources from the Application spec
	sources, err := extractSources(app)
	if err != nil {
		logger.Warnf("Failed to extract sources from Application: %v", err)
		return apis.ErrGeneric(fmt.Sprintf("failed to extract sources: %v", err), "spec")
	}

	// Get chart policy config from context
	cfg := config.FromContext(ctx)
	if cfg == nil || cfg.ChartPolicyConfig == nil {
		logger.Debug("No chart policy config found, skipping validation")
		return nil
	}

	var errs *apis.FieldError

	for i, src := range sources {
		// Skip non-OCI sources (git repos, etc.)
		if !strings.HasPrefix(src.RepoURL, "oci://") {
			continue
		}

		// Skip if no chart specified (raw manifests)
		if src.Chart == "" {
			continue
		}

		// Build the OCI chart reference
		chartRef := buildChartRef(src)
		logger.Infof("Validating chart signature: %s", chartRef)

		// Get matching policies
		policies, matchErr := cfg.ChartPolicyConfig.GetMatchingPolicies(chartRef)
		if matchErr != nil {
			logger.Warnf("Error matching policies for chart %s: %v", chartRef, matchErr)
		}

		if len(policies) == 0 {
			// No policies match - check NoMatchPolicyCharts
			err := setNoMatchingChartPoliciesError(ctx, chartRef, i)
			if err != nil {
				errs = errs.Also(err)
			}
			continue
		}

		// Validate against each matching policy
		for policyName, policy := range policies {
			if err := v.validateChartPolicy(ctx, chartRef, &policy); err != nil {
				fieldPath := fmt.Sprintf("spec.source[%d]", i)
				if policy.Mode == "warn" {
					logger.Warnf("Chart %s failed policy %s (warn mode): %v", chartRef, policyName, err)
					// In warn mode, we don't add to errors
				} else {
					errs = errs.Also(apis.ErrGeneric(
						fmt.Sprintf("chart %s failed policy %s: %v", chartRef, policyName, err),
						fieldPath,
					))
				}
			}
		}
	}

	return errs
}

// ValidateApplicationDuck validates OCI Helm chart signatures on ArgoCD Application resources
// using the typed duck type.
func (v *Validator) ValidateApplicationDuck(ctx context.Context, app *argoduckv1.Application) *apis.FieldError {
	logger := logging.FromContext(ctx)

	// Get sources from the duck type
	sources := app.GetSources()

	// Get chart policy config from context
	cfg := config.FromContext(ctx)
	if cfg == nil || cfg.ChartPolicyConfig == nil {
		logger.Debug("No chart policy config found, skipping validation")
		return nil
	}

	var errs *apis.FieldError

	for i, src := range sources {
		// Skip non-OCI sources (git repos, etc.)
		if !strings.HasPrefix(src.RepoURL, "oci://") {
			continue
		}

		// Skip if no chart specified (raw manifests)
		if src.Chart == "" {
			continue
		}

		// Build the OCI chart reference
		appSrc := ApplicationSource{
			RepoURL:        src.RepoURL,
			Chart:          src.Chart,
			TargetRevision: src.TargetRevision,
		}
		chartRef := buildChartRef(appSrc)
		logger.Infof("Validating chart signature: %s", chartRef)

		// Get matching policies
		policies, matchErr := cfg.ChartPolicyConfig.GetMatchingPolicies(chartRef)
		if matchErr != nil {
			logger.Warnf("Error matching policies for chart %s: %v", chartRef, matchErr)
		}

		if len(policies) == 0 {
			// No policies match - check NoMatchPolicyCharts
			err := setNoMatchingChartPoliciesError(ctx, chartRef, i)
			if err != nil {
				errs = errs.Also(err)
			}
			continue
		}

		// Validate against each matching policy
		for policyName, policy := range policies {
			if err := v.validateChartPolicy(ctx, chartRef, &policy); err != nil {
				fieldPath := fmt.Sprintf("spec.source[%d]", i)
				if policy.Mode == "warn" {
					logger.Warnf("Chart %s failed policy %s (warn mode): %v", chartRef, policyName, err)
				} else {
					errs = errs.Also(apis.ErrGeneric(
						fmt.Sprintf("chart %s failed policy %s: %v", chartRef, policyName, err),
						fieldPath,
					))
				}
			}
		}
	}

	return errs
}

// extractSources extracts ApplicationSource entries from an ArgoCD Application.
// Supports both single source (spec.source) and multi-source (spec.sources) Applications.
func extractSources(app *unstructured.Unstructured) ([]ApplicationSource, error) {
	spec, ok, err := unstructured.NestedMap(app.Object, "spec")
	if err != nil || !ok {
		return nil, fmt.Errorf("invalid Application spec")
	}

	var sources []ApplicationSource

	// Single source (spec.source)
	if source, ok, _ := unstructured.NestedMap(spec, "source"); ok {
		sources = append(sources, parseSource(source))
	}

	// Multi-source (spec.sources) - ArgoCD 2.6+
	if sourcesRaw, ok, _ := unstructured.NestedSlice(spec, "sources"); ok {
		for _, s := range sourcesRaw {
			if source, ok := s.(map[string]interface{}); ok {
				sources = append(sources, parseSource(source))
			}
		}
	}

	return sources, nil
}

// parseSource extracts ApplicationSource fields from a source map
func parseSource(source map[string]interface{}) ApplicationSource {
	return ApplicationSource{
		RepoURL:        getString(source, "repoURL"),
		Chart:          getString(source, "chart"),
		TargetRevision: getString(source, "targetRevision"),
	}
}

// getString safely extracts a string value from a map
func getString(m map[string]interface{}, key string) string {
	if v, ok := m[key].(string); ok {
		return v
	}
	return ""
}

// buildChartRef constructs the full OCI chart reference from an ApplicationSource
func buildChartRef(src ApplicationSource) string {
	// repoURL is already "oci://registry/path"
	// chart is the chart name
	ref := fmt.Sprintf("%s/%s", src.RepoURL, src.Chart)

	// Add version/tag if specified
	if src.TargetRevision != "" {
		if strings.HasPrefix(src.TargetRevision, "sha256:") {
			ref = fmt.Sprintf("%s@%s", ref, src.TargetRevision)
		} else {
			ref = fmt.Sprintf("%s:%s", ref, src.TargetRevision)
		}
	}

	return ref
}

// setNoMatchingChartPoliciesError returns nil if the no matching policies behavior
// has been set to allow or has not been set. Otherwise returns either a warning
// or error based on the NoMatchPolicyCharts config.
func setNoMatchingChartPoliciesError(ctx context.Context, chartRef string, index int) *apis.FieldError {
	pcConfig := policycontrollerconfig.FromContextOrDefaults(ctx)

	noMatchingPolicyError := apis.ErrGeneric(
		fmt.Sprintf("no matching policies for chart %s", chartRef),
		"chart",
	).ViaFieldIndex("spec.source", index)

	if pcConfig == nil {
		// Fail closed if we can't get config
		return noMatchingPolicyError
	}

	switch pcConfig.NoMatchPolicyCharts {
	case policycontrollerconfig.AllowAll:
		return nil
	case policycontrollerconfig.DenyAll:
		return noMatchingPolicyError
	case policycontrollerconfig.WarnAll:
		return noMatchingPolicyError.At(apis.WarningLevel)
	default:
		// Fail closed for unknown values
		return noMatchingPolicyError
	}
}

// validateChartPolicy validates an OCI chart reference against a ClusterChartPolicy.
// This reuses the existing signature verification infrastructure.
func (v *Validator) validateChartPolicy(ctx context.Context, chartRef string, policy *webhookccp.ClusterChartPolicy) error {
	logger := logging.FromContext(ctx)
	logger.Debugf("Validating chart %s against policy with %d authorities", chartRef, len(policy.Authorities))

	// Strip oci:// prefix for OCI operations
	refStr := strings.TrimPrefix(chartRef, "oci://")

	// For each authority, attempt verification
	// At least one authority must pass
	var lastErr error
	for _, authority := range policy.Authorities {
		if err := v.validateChartAuthority(ctx, refStr, &authority); err != nil {
			lastErr = err
			logger.Debugf("Authority %s failed for chart %s: %v", authority.Name, chartRef, err)
			continue
		}
		// Authority passed
		logger.Infof("Chart %s verified by authority %s", chartRef, authority.Name)
		return nil
	}

	if lastErr != nil {
		return fmt.Errorf("no authorities passed validation: %w", lastErr)
	}
	return fmt.Errorf("no authorities configured")
}

// validateChartAuthority validates an OCI chart against a single authority.
// This reuses the existing cosign verification infrastructure for OCI artifacts.
func (v *Validator) validateChartAuthority(ctx context.Context, refStr string, authority *webhookccp.Authority) error {
	logger := logging.FromContext(ctx)

	// Handle static authority (always pass/fail)
	if authority.Static != nil {
		return validateStaticAuthority(authority)
	}

	// Parse the OCI reference
	ref, err := name.ParseReference(refStr)
	if err != nil {
		return fmt.Errorf("parsing chart reference %s: %w", refStr, err)
	}

	// Build keychain with cloud provider support (GCP, AWS, Azure)
	k8skc, err := registryauth.NewK8sKeychain(ctx, kubeclient.Get(ctx), k8schain.Options{})
	if err != nil {
		return fmt.Errorf("creating registry keychain: %w", err)
	}

	// For GAR (*.pkg.dev), try using Google ADC token source first
	// This works with GKE workload identity via the metadata server
	var kc authn.Keychain
	if strings.Contains(refStr, ".pkg.dev") {
		googleAuth, err := google.NewEnvAuthenticator(ctx)
		if err != nil {
			logger.Warnf("Failed to create Google authenticator, falling back to default keychain: %v", err)
			kc = k8skc
		} else {
			// Wrap the authenticator in a keychain that always returns it for pkg.dev registries
			kc = &garKeychain{auth: googleAuth, fallback: k8skc}
		}
	} else {
		kc = k8skc
	}

	// Build remote options with cloud-aware keychain for registry auth
	remoteOpts := []ociremote.Option{
		ociremote.WithRemoteOptions(
			remote.WithContext(ctx),
			remote.WithAuthFromKeychain(kc),
		),
	}

	// Verify based on authority type
	// Check attestations first since an authority can have both attestations and keyless
	switch {
	case len(authority.Attestations) > 0:
		// Attestation-based verification (for cosign v3 bundle signatures)
		// Note: ValidatePolicyAttestationsForAuthority builds its own checkOpts internally
		cipAuthority := webhookcip.Authority(*authority)
		attestations, err := ValidatePolicyAttestationsForAuthority(ctx, ref, cipAuthority, remoteOpts...)
		if err != nil {
			return fmt.Errorf("attestation validation failed for authority %s: %w", authority.Name, err)
		}
		if len(attestations) == 0 {
			return fmt.Errorf("no attestations validated for authority %s", authority.Name)
		}
		logger.Debugf("Chart %s validated with %d attestation types using authority %s", refStr, len(attestations), authority.Name)
		return nil

	case authority.Key != nil:
		// Key-based verification
		if len(authority.Key.PublicKeys) == 0 {
			return fmt.Errorf("authority %s has no public keys configured", authority.Name)
		}
		checkOpts, err := checkOptsFromAuthority(ctx, webhookcip.Authority(*authority), remoteOpts...)
		if err != nil {
			return fmt.Errorf("building check options for authority %s: %w", authority.Name, err)
		}
		sigs, err := valid(ctx, ref, authority.Key.PublicKeys, authority.Key.HashAlgorithmCode, checkOpts)
		if err != nil {
			return fmt.Errorf("key-based signature validation failed for authority %s: %w", authority.Name, err)
		}
		logger.Debugf("Chart %s validated with %d signatures using key authority %s", refStr, len(sigs), authority.Name)
		return nil

	case authority.Keyless != nil:
		// Keyless (Fulcio) verification - requires either URL or TrustRootRef
		if authority.Keyless.URL == nil && authority.Keyless.TrustRootRef == "" {
			return fmt.Errorf("authority %s has no keyless URL or trustRootRef configured", authority.Name)
		}
		checkOpts, err := checkOptsFromAuthority(ctx, webhookcip.Authority(*authority), remoteOpts...)
		if err != nil {
			return fmt.Errorf("building check options for authority %s: %w", authority.Name, err)
		}
		sigs, err := validSignatures(ctx, ref, checkOpts)
		if err != nil {
			return fmt.Errorf("keyless signature validation failed for authority %s: %w", authority.Name, err)
		}
		logger.Debugf("Chart %s validated with %d signatures using keyless authority %s", refStr, len(sigs), authority.Name)
		return nil

	case authority.RFC3161Timestamp != nil:
		// RFC3161 Timestamp verification
		checkOpts, err := checkOptsFromAuthority(ctx, webhookcip.Authority(*authority), remoteOpts...)
		if err != nil {
			return fmt.Errorf("building check options for authority %s: %w", authority.Name, err)
		}
		sigs, err := validSignatures(ctx, ref, checkOpts)
		if err != nil {
			return fmt.Errorf("TSA signature validation failed for authority %s: %w", authority.Name, err)
		}
		logger.Debugf("Chart %s validated with %d signatures using TSA authority %s", refStr, len(sigs), authority.Name)
		return nil

	default:
		return fmt.Errorf("authority %s has no key, keyless, static, or TSA configuration", authority.Name)
	}
}

// validateStaticAuthority handles static authority validation (pass/fail actions)
func validateStaticAuthority(authority *webhookccp.Authority) error {
	if authority.Static == nil {
		return fmt.Errorf("static authority configuration is nil")
	}

	switch authority.Static.Action {
	case "pass":
		return nil
	case "fail":
		if authority.Static.Message != "" {
			return fmt.Errorf("static authority failed: %s", authority.Static.Message)
		}
		return fmt.Errorf("static authority %s configured to fail", authority.Name)
	default:
		return fmt.Errorf("unknown static action: %s", authority.Static.Action)
	}
}

// garKeychain wraps a Google authenticator for use with GAR (pkg.dev) registries.
// It returns the Google auth for pkg.dev registries and falls back for others.
type garKeychain struct {
	auth     authn.Authenticator
	fallback authn.Keychain
}

func (g *garKeychain) Resolve(target authn.Resource) (authn.Authenticator, error) {
	if strings.Contains(target.RegistryStr(), ".pkg.dev") {
		return g.auth, nil
	}
	return g.fallback.Resolve(target)
}
