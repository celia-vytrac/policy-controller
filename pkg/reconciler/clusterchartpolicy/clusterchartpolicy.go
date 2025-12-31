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
	"context"
	"crypto"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/sigstore/policy-controller/pkg/apis/config"
	"github.com/sigstore/policy-controller/pkg/apis/policy/v1alpha1"
	"github.com/sigstore/policy-controller/pkg/apis/signaturealgo"
	clusterchartpolicyreconciler "github.com/sigstore/policy-controller/pkg/client/injection/reconciler/policy/v1alpha1/clusterchartpolicy"
	"github.com/sigstore/policy-controller/pkg/reconciler/clusterchartpolicy/resources"
	webhookccp "github.com/sigstore/policy-controller/pkg/webhook/clusterchartpolicy"
	"github.com/sigstore/sigstore/pkg/cryptoutils"

	corev1 "k8s.io/api/core/v1"
	apierrs "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	corev1listers "k8s.io/client-go/listers/core/v1"

	"knative.dev/pkg/logging"
	"knative.dev/pkg/reconciler"
	"knative.dev/pkg/system"
	"knative.dev/pkg/tracker"

	sigs "github.com/sigstore/cosign/v2/pkg/signature"
	"github.com/sigstore/sigstore/pkg/signature/kms"
	signatureoptions "github.com/sigstore/sigstore/pkg/signature/options"
)

// Reconciler implements clusterchartpolicyreconciler.Interface for
// ClusterChartPolicy resources.
type Reconciler struct {
	tracker         tracker.Interface
	secretlister    corev1listers.SecretLister
	configmaplister corev1listers.ConfigMapLister
	kubeclient      kubernetes.Interface
}

// Check that our Reconciler implements Interface as well as finalizer
var _ clusterchartpolicyreconciler.Interface = (*Reconciler)(nil)
var _ clusterchartpolicyreconciler.Finalizer = (*Reconciler)(nil)

// ReconcileKind implements Interface.ReconcileKind.
func (r *Reconciler) ReconcileKind(ctx context.Context, ccp *v1alpha1.ClusterChartPolicy) reconciler.Event {
	ccp.Status.InitializeConditions()
	ccpCopy, ccpErr := r.inlinePublicKeys(ctx, ccp)
	if ccpErr != nil {
		r.handleCCPError(ctx, ccp.Name)
		ccp.Status.MarkInlineKeysFailed(ccpErr.Error())
		return ccpErr
	}
	ccp.Status.MarkInlineKeysOk()

	ccpErr = r.inlinePolicies(ctx, ccpCopy)
	if ccpErr != nil {
		r.handleCCPError(ctx, ccp.Name)
		ccp.Status.MarkInlinePoliciesFailed(ccpErr.Error())
		return ccpErr
	}
	ccp.Status.MarkInlinePoliciesOk()

	webhookCCP := webhookccp.ConvertClusterChartPolicyV1alpha1ToWebhook(ccpCopy)

	// See if the CM holding configs exists
	existing, err := r.configmaplister.ConfigMaps(system.Namespace()).Get(config.ChartPoliciesConfigName)
	if err != nil {
		if !apierrs.IsNotFound(err) {
			logging.FromContext(ctx).Errorf("Failed to get configmap: %v", err)
			ccp.Status.MarkCMUpdateFailed(err.Error())
			return err
		}
		// Does not exist, create it.
		cm, err := resources.NewConfigMap(system.Namespace(), config.ChartPoliciesConfigName, ccp.Name, webhookCCP)
		if err != nil {
			logging.FromContext(ctx).Errorf("Failed to construct configmap: %v", err)
			ccp.Status.MarkCMUpdateFailed(err.Error())
			return err
		}
		_, err = r.kubeclient.CoreV1().ConfigMaps(system.Namespace()).Create(ctx, cm, metav1.CreateOptions{})
		if err != nil {
			ccp.Status.MarkCMUpdateFailed(err.Error())
			return err
		}
		ccp.Status.MarkCMUpdatedOK()
		return err
	}

	// Check if we need to update the configmap or not.
	patchBytes, err := resources.CreatePatch(system.Namespace(), config.ChartPoliciesConfigName, ccp.Name, existing.DeepCopy(), webhookCCP)
	if err != nil {
		logging.FromContext(ctx).Errorf("Failed to create patch: %v", err)
		ccp.Status.MarkCMUpdateFailed(err.Error())
		return err
	}
	if len(patchBytes) > 0 {
		_, err = r.kubeclient.CoreV1().ConfigMaps(system.Namespace()).Patch(ctx, config.ChartPoliciesConfigName, types.JSONPatchType, patchBytes, metav1.PatchOptions{})
		if err != nil {
			ccp.Status.MarkCMUpdateFailed(err.Error())
			return err
		}
	}
	ccp.Status.MarkCMUpdatedOK()
	return nil
}

// FinalizeKind implements Interface.ReconcileKind.
func (r *Reconciler) FinalizeKind(ctx context.Context, ccp *v1alpha1.ClusterChartPolicy) reconciler.Event {
	existing, err := r.configmaplister.ConfigMaps(system.Namespace()).Get(config.ChartPoliciesConfigName)
	if err != nil {
		if !apierrs.IsNotFound(err) {
			logging.FromContext(ctx).Errorf("Failed to get configmap: %v", err)
			return err
		}
		return nil
	}
	return r.removeCCPEntry(ctx, existing, ccp.Name)
}

func (r *Reconciler) handleCCPError(ctx context.Context, ccpName string) {
	existing, err := r.configmaplister.ConfigMaps(system.Namespace()).Get(config.ChartPoliciesConfigName)
	if err != nil {
		if !apierrs.IsNotFound(err) {
			logging.FromContext(ctx).Errorf("Failed to get configmap: %v", err)
		}
	} else if err := r.removeCCPEntry(ctx, existing, ccpName); err != nil {
		logging.FromContext(ctx).Errorf("Failed to remove CCP entry from configmap: %v", err)
	}
}

// inlinePublicKeys will go through the CCP and try to read the referenced
// secrets, KMS keys and convert them into inlined data.
func (r *Reconciler) inlinePublicKeys(ctx context.Context, ccp *v1alpha1.ClusterChartPolicy) (*v1alpha1.ClusterChartPolicy, error) {
	ret := ccp.DeepCopy()
	for i := range ret.Spec.Authorities {
		authority := &ret.Spec.Authorities[i]
		if authority.Key != nil && authority.Key.SecretRef != nil {
			if err := r.inlineAndTrackSecret(ctx, ret, authority.Key); err != nil {
				logging.FromContext(ctx).Errorf("Failed to read secret %q: %v", authority.Key.SecretRef.Name, err)
				return nil, err
			}
		}
		if authority.Keyless != nil && authority.Keyless.CACert != nil &&
			authority.Keyless.CACert.SecretRef != nil {
			if err := r.inlineAndTrackSecret(ctx, ret, authority.Keyless.CACert); err != nil {
				logging.FromContext(ctx).Errorf("Failed to read secret %q: %v", authority.Keyless.CACert.SecretRef.Name, err)
				return nil, err
			}
		}
		if authority.Key != nil && strings.Contains(authority.Key.KMS, "://") {
			pubKeyString, err := getKMSPublicKey(ctx, authority.Key.KMS, authority.Key.HashAlgorithm)
			if err != nil {
				return nil, err
			}
			authority.Key.Data = pubKeyString
			authority.Key.KMS = ""
		}
	}
	return ret, nil
}

func getKMSPublicKey(ctx context.Context, keyID string, hashAlgorithm string) (string, error) {
	algorithm := crypto.SHA256
	if hashAlgorithm != "" {
		var err error
		algorithm, err = signaturealgo.HashAlgorithm(hashAlgorithm)
		if err != nil {
			logging.FromContext(ctx).Errorf("Failed to extract the signature hash algorithm: %w", err)
			return "", fmt.Errorf("failed to extract the signature hash algorithm: %w", err)
		}
	}
	kmsSigner, err := kms.Get(ctx, keyID, algorithm)
	if err != nil {
		logging.FromContext(ctx).Errorf("Failed to read KMS key ID %q: %v", keyID, err)
		return "", err
	}
	pemBytes, err := sigs.PublicKeyPem(kmsSigner, signatureoptions.WithContext(ctx))
	if err != nil {
		return "", err
	}
	return string(pemBytes), nil
}

func (r *Reconciler) inlineAndTrackSecret(ctx context.Context, ccp *v1alpha1.ClusterChartPolicy, keyref *v1alpha1.KeyRef) error {
	if err := r.tracker.TrackReference(tracker.Reference{
		APIVersion: "v1",
		Kind:       "Secret",
		Namespace:  system.Namespace(),
		Name:       keyref.SecretRef.Name,
	}, ccp); err != nil {
		return fmt.Errorf("failed to track changes to secret %q : %w", keyref.SecretRef.Name, err)
	}
	secret, err := r.secretlister.Secrets(system.Namespace()).Get(keyref.SecretRef.Name)
	if err != nil {
		return err
	}
	if len(secret.Data) == 0 {
		return fmt.Errorf("secret %q contains no data", keyref.SecretRef.Name)
	}
	if len(secret.Data) > 1 {
		return fmt.Errorf("secret %q contains multiple data entries, only one is supported", keyref.SecretRef.Name)
	}
	for k, v := range secret.Data {
		logging.FromContext(ctx).Infof("inlining secret %q key %q", keyref.SecretRef.Name, k)
		publicKey, err := cryptoutils.UnmarshalPEMToPublicKey(v)
		if err != nil || publicKey == nil {
			return fmt.Errorf("secret %q contains an invalid public key: %w", keyref.SecretRef.Name, err)
		}
		keyref.Data = string(v)
		keyref.SecretRef = nil
	}
	return nil
}

func (r *Reconciler) inlinePolicies(ctx context.Context, ccp *v1alpha1.ClusterChartPolicy) error {
	for _, authority := range ccp.Spec.Authorities {
		for _, att := range authority.Attestations {
			if att.Policy != nil && att.Policy.ConfigMapRef != nil {
				err := r.inlineAndTrackConfigMap(ctx, ccp, att.Policy)
				if err != nil {
					logging.FromContext(ctx).Errorf("Failed to read configmap %q: %v", att.Policy.ConfigMapRef.Name, err)
					return err
				}
			}
			if att.Policy != nil && att.Policy.Remote != nil {
				err := r.inlinePolicyURL(ctx, att.Policy)
				if err != nil {
					logging.FromContext(ctx).Errorf("Failed to read policy url %s: %v", ccp.Spec.Policy.Remote.URL.String(), err)
					return err
				}
			}
		}
	}
	if ccp.Spec.Policy != nil && ccp.Spec.Policy.ConfigMapRef != nil {
		err := r.inlineAndTrackConfigMap(ctx, ccp, ccp.Spec.Policy)
		if err != nil {
			logging.FromContext(ctx).Errorf("Failed to read configmap %q: %v", ccp.Spec.Policy.ConfigMapRef.Name, err)
			return err
		}
	}
	if ccp.Spec.Policy != nil && ccp.Spec.Policy.Remote != nil {
		err := r.inlinePolicyURL(ctx, ccp.Spec.Policy)
		if err != nil {
			logging.FromContext(ctx).Errorf("Failed to read policy url %s: %v", ccp.Spec.Policy.Remote.URL.String(), err)
			return err
		}
	}
	return nil
}

func (r *Reconciler) inlinePolicyURL(ctx context.Context, policyRef *v1alpha1.Policy) error {
	logging.FromContext(ctx).Infof("inlining policy url %q", policyRef.Remote.URL.String())
	resp, err := http.Get(policyRef.Remote.URL.String())
	if err != nil {
		return fmt.Errorf("failed to fetch content from policy url: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("failed to fetch content from policy url with code %q", resp.StatusCode)
	}
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("failed to read policy url response: %w", err)
	}
	sha256Sum := fmt.Sprintf("%x", sha256.Sum256(data))
	if sha256Sum != policyRef.Remote.Sha256sum {
		return fmt.Errorf("failed to check sha256sum from policy remote: %s got %s", policyRef.Remote.Sha256sum, sha256Sum)
	}
	policyRef.Data = string(data)
	policyRef.Remote = nil
	return nil
}

func (r *Reconciler) inlineAndTrackConfigMap(ctx context.Context, ccp *v1alpha1.ClusterChartPolicy, policyRef *v1alpha1.Policy) error {
	cmName := policyRef.ConfigMapRef.Name
	keyName := policyRef.ConfigMapRef.Key
	if err := r.tracker.TrackReference(tracker.Reference{
		APIVersion: "v1",
		Kind:       "ConfigMap",
		Namespace:  system.Namespace(),
		Name:       cmName,
	}, ccp); err != nil {
		return fmt.Errorf("failed to track changes to configmap %q : %w", cmName, err)
	}
	cm, err := r.configmaplister.ConfigMaps(system.Namespace()).Get(cmName)
	if err != nil {
		return err
	}
	if len(cm.Data) == 0 {
		return fmt.Errorf("configmap %q contains no data", cmName)
	}
	if cm.Data[keyName] == "" {
		return fmt.Errorf("configmap %q does not contain key %s", cmName, keyName)
	}
	logging.FromContext(ctx).Infof("inlining configmap %q key %q", cmName, keyName)
	policyRef.Data = cm.Data[keyName]
	policyRef.ConfigMapRef = nil
	return nil
}

func (r *Reconciler) removeCCPEntry(ctx context.Context, cm *corev1.ConfigMap, ccpName string) error {
	patchBytes, err := resources.CreateRemovePatch(system.Namespace(), config.ChartPoliciesConfigName, cm.DeepCopy(), ccpName)
	if err != nil {
		logging.FromContext(ctx).Errorf("Failed to create remove patch: %v", err)
		return err
	}
	if len(patchBytes) > 0 {
		_, err = r.kubeclient.CoreV1().ConfigMaps(system.Namespace()).Patch(ctx, config.ChartPoliciesConfigName, types.JSONPatchType, patchBytes, metav1.PatchOptions{})
		return err
	}
	return nil
}
