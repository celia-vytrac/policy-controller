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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"

	logtesting "knative.dev/pkg/logging/testing"

	"github.com/sigstore/policy-controller/pkg/apis/config"
	"github.com/sigstore/policy-controller/pkg/apis/policy/v1alpha1"
	fakecosignclient "github.com/sigstore/policy-controller/pkg/client/injection/client/fake"
	"github.com/sigstore/policy-controller/pkg/client/injection/reconciler/policy/v1alpha1/clusterchartpolicy"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clientgotesting "k8s.io/client-go/testing"
	fakekubeclient "knative.dev/pkg/client/injection/kube/client/fake"
	"knative.dev/pkg/configmap"
	"knative.dev/pkg/controller"
	"knative.dev/pkg/system"
	"knative.dev/pkg/tracker"

	. "github.com/sigstore/policy-controller/pkg/reconciler/testing/v1alpha1"
	. "knative.dev/pkg/reconciler/testing"
	_ "knative.dev/pkg/system/testing"
)

const (
	ccpName           = "test-ccp"
	ccpKMSName        = "test-kms-ccp"
	testCCPKey        = "test-ccp"
	ccpName2          = "test-ccp-2"
	testCCPKey2       = "test-ccp-2"
	ccpKeySecretName  = "publickey-key"
	chartGlob         = "oci://ghcr.io/example/*"
	fakeCCPKMSKey     = "fakekms://keyccp"
	ccpPolicyCMName   = "policy-configmap"
	ccpPolicyCMKey    = "policy-configmap-key"

	// Just some public key that was laying around, only format matters.
	ccpValidPublicKeyData = `-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAExB6+H6054/W1SJgs5JR6AJr6J35J
RCTfQ5s1kD+hGMSE1rH7s46hmXEeyhnlRnaGF8eMU/SBJE/2NKPnxE7WzQ==
-----END PUBLIC KEY-----`

	// Patch for replacing a single entry in the ConfigMap
	replaceCCPPatch = `[{"op":"replace","path":"/data/test-ccp","value":"{\"uid\":\"test-uid\",\"resourceVersion\":\"0123456789\",\"charts\":[{\"glob\":\"oci://ghcr.io/example/*\"}],\"authorities\":[{\"name\":\"authority-0\",\"key\":{\"data\":\"-----BEGIN PUBLIC KEY-----\\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAExB6+H6054/W1SJgs5JR6AJr6J35J\\nRCTfQ5s1kD+hGMSE1rH7s46hmXEeyhnlRnaGF8eMU/SBJE/2NKPnxE7WzQ==\\n-----END PUBLIC KEY-----\"}}],\"mode\":\"enforce\"}"}]`

	// Patch for removing the last entry
	removeCCPDataPatch = `[{"op":"remove","path":"/data"}]`

	// Patch for removing only a single entry
	removeSingleCCPEntryPatch = `[{"op":"remove","path":"/data/test-ccp"}]`

	ccpResourceVersion = "0123456789"
	ccpUID             = "test-uid"
)

func TestReconcile(t *testing.T) {
	privKMSKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("error generating ecdsa private key: %v", err)
	}

	table := TableTest{{
		Name: "bad workqueue key",
		Key:  "too/many/parts",
	}, {
		Name: "key not found",
		Key:  "foo/not-found",
	}, {
		Name: "ClusterChartPolicy not found",
		Key:  testCCPKey,
	}, {
		Name: "ClusterChartPolicy is being deleted, doesn't exist, no changes",
		Key:  testCCPKey,
		Objects: []runtime.Object{
			NewClusterChartPolicy(ccpName,
				WithClusterChartPolicyDeletionTimestamp),
		},
	}, {
		Name: "ClusterChartPolicy with glob and inline key data, added to cm and finalizer",
		Key:  testCCPKey,

		SkipNamespaceValidation: true,
		Objects: []runtime.Object{
			NewClusterChartPolicy(ccpName,
				WithCCPUID(ccpUID),
				WithCCPResourceVersion(ccpResourceVersion),
				WithCCPMode("enforce"),
				WithChartPattern(v1alpha1.ChartPattern{
					Glob: chartGlob,
				}),
				WithCCPAuthority(v1alpha1.Authority{
					Key: &v1alpha1.KeyRef{
						Data: ccpValidPublicKeyData,
					}}))},
		WantCreates: []runtime.Object{
			makeCCPConfigMap(),
		},
		WantPatches: []clientgotesting.PatchActionImpl{
			patchCCPFinalizers(system.Namespace(), ccpName),
		},
		WantEvents: []string{
			Eventf(corev1.EventTypeNormal, "FinalizerUpdate", `Updated "test-ccp" finalizers`),
		},
		WantStatusUpdates: []clientgotesting.UpdateActionImpl{{
			Object: NewClusterChartPolicy(ccpName,
				WithCCPUID(ccpUID),
				WithCCPResourceVersion(ccpResourceVersion),
				WithCCPMode("enforce"),
				WithChartPattern(v1alpha1.ChartPattern{
					Glob: chartGlob,
				}),
				WithCCPAuthority(v1alpha1.Authority{
					Key: &v1alpha1.KeyRef{
						Data: ccpValidPublicKeyData,
					}}),
				MarkCCPReady),
		}},
	}, {
		Name: "ClusterChartPolicy with glob and inline key data, already exists, no patch",
		Key:  testCCPKey,

		SkipNamespaceValidation: true,
		Objects: []runtime.Object{
			NewClusterChartPolicy(ccpName,
				WithCCPUID(ccpUID),
				WithCCPResourceVersion(ccpResourceVersion),
				WithCCPMode("enforce"),
				WithCCPFinalizer,
				WithChartPattern(v1alpha1.ChartPattern{
					Glob: chartGlob,
				}),
				WithCCPAuthority(v1alpha1.Authority{
					Key: &v1alpha1.KeyRef{
						Data: ccpValidPublicKeyData,
					}}),
				MarkCCPReady),
			makeCCPConfigMap(),
		},
	}, {
		Name: "ClusterChartPolicy with glob and inline key data, needs a patch",
		Key:  testCCPKey,

		SkipNamespaceValidation: true,
		Objects: []runtime.Object{
			NewClusterChartPolicy(ccpName,
				WithCCPUID(ccpUID),
				WithCCPResourceVersion(ccpResourceVersion),
				WithCCPFinalizer,
				WithChartPattern(v1alpha1.ChartPattern{
					Glob: chartGlob,
				}),
				WithCCPAuthority(v1alpha1.Authority{
					Key: &v1alpha1.KeyRef{
						Data: ccpValidPublicKeyData,
					}})),
			makeDifferentCCPConfigMap(),
		},
		WantPatches: []clientgotesting.PatchActionImpl{
			makeCCPPatch(replaceCCPPatch),
		},
		WantStatusUpdates: []clientgotesting.UpdateActionImpl{{
			Object: NewClusterChartPolicy(ccpName,
				WithCCPUID(ccpUID),
				WithCCPResourceVersion(ccpResourceVersion),
				WithCCPFinalizer,
				WithChartPattern(v1alpha1.ChartPattern{
					Glob: chartGlob,
				}),
				WithCCPAuthority(v1alpha1.Authority{
					Key: &v1alpha1.KeyRef{
						Data: ccpValidPublicKeyData,
					}}),
				MarkCCPReady),
		}},
	}, {
		Name: "ClusterChartPolicy with glob and inline key data, patch fails",
		Key:  testCCPKey,

		SkipNamespaceValidation: true,
		Objects: []runtime.Object{
			NewClusterChartPolicy(ccpName,
				WithCCPUID(ccpUID),
				WithCCPResourceVersion(ccpResourceVersion),
				WithCCPFinalizer,
				WithChartPattern(v1alpha1.ChartPattern{
					Glob: chartGlob,
				}),
				WithCCPAuthority(v1alpha1.Authority{
					Key: &v1alpha1.KeyRef{
						Data: ccpValidPublicKeyData,
					}})),
			makeDifferentCCPConfigMap(),
		},
		WantPatches: []clientgotesting.PatchActionImpl{
			makeCCPPatch(replaceCCPPatch),
		},
		WithReactors: []clientgotesting.ReactionFunc{
			InduceFailure("patch", "configmaps"),
		},
		WantErr: true,
		WantEvents: []string{
			Eventf(corev1.EventTypeWarning, "InternalError", "inducing failure for patch configmaps"),
		},
		WantStatusUpdates: []clientgotesting.UpdateActionImpl{{
			Object: NewClusterChartPolicy(ccpName,
				WithCCPUID(ccpUID),
				WithCCPResourceVersion(ccpResourceVersion),
				WithCCPFinalizer,
				WithChartPattern(v1alpha1.ChartPattern{
					Glob: chartGlob,
				}),
				WithCCPAuthority(v1alpha1.Authority{
					Key: &v1alpha1.KeyRef{
						Data: ccpValidPublicKeyData,
					}}),
				WithCCPInitConditions,
				WithCCPObservedGeneration(1),
				WithCCPMarkInlineKeysOk,
				WithCCPMarkInlinePoliciesOk,
				WithCCPMarkCMUpdateFailed("inducing failure for patch configmaps")),
		}},
	}, {
		Name: "ClusterChartPolicy with secret ref, secret not found",
		Key:  testCCPKey,

		SkipNamespaceValidation: true,
		Objects: []runtime.Object{
			NewClusterChartPolicy(ccpName,
				WithCCPUID(ccpUID),
				WithCCPResourceVersion(ccpResourceVersion),
				WithCCPFinalizer,
				WithChartPattern(v1alpha1.ChartPattern{
					Glob: chartGlob,
				}),
				WithCCPAuthority(v1alpha1.Authority{
					Key: &v1alpha1.KeyRef{
						SecretRef: &corev1.SecretReference{
							Name: ccpKeySecretName,
						},
					}})),
		},
		WantErr: true,
		WantEvents: []string{
			Eventf(corev1.EventTypeWarning, "InternalError", `secret "publickey-key" not found`),
		},
		WantStatusUpdates: []clientgotesting.UpdateActionImpl{{
			Object: NewClusterChartPolicy(ccpName,
				WithCCPUID(ccpUID),
				WithCCPResourceVersion(ccpResourceVersion),
				WithCCPFinalizer,
				WithChartPattern(v1alpha1.ChartPattern{
					Glob: chartGlob,
				}),
				WithCCPAuthority(v1alpha1.Authority{
					Key: &v1alpha1.KeyRef{
						SecretRef: &corev1.SecretReference{
							Name: ccpKeySecretName,
						},
					}}),
				WithCCPInitConditions,
				WithCCPObservedGeneration(1),
				WithCCPMarkInlineKeysFailed(`secret "publickey-key" not found`)),
		}},
	}, {
		Name: "ClusterChartPolicy with secret ref, secret exists, inlines key",
		Key:  testCCPKey,

		SkipNamespaceValidation: true,
		Objects: []runtime.Object{
			NewClusterChartPolicy(ccpName,
				WithCCPUID(ccpUID),
				WithCCPResourceVersion(ccpResourceVersion),
				WithCCPFinalizer,
				WithChartPattern(v1alpha1.ChartPattern{
					Glob: chartGlob,
				}),
				WithCCPAuthority(v1alpha1.Authority{
					Key: &v1alpha1.KeyRef{
						SecretRef: &corev1.SecretReference{
							Name: ccpKeySecretName,
						},
					}})),
			makeSecret(ccpKeySecretName, ccpValidPublicKeyData),
		},
		WantCreates: []runtime.Object{
			makeCCPConfigMap(),
		},
		WantStatusUpdates: []clientgotesting.UpdateActionImpl{{
			Object: NewClusterChartPolicy(ccpName,
				WithCCPUID(ccpUID),
				WithCCPResourceVersion(ccpResourceVersion),
				WithCCPFinalizer,
				WithChartPattern(v1alpha1.ChartPattern{
					Glob: chartGlob,
				}),
				WithCCPAuthority(v1alpha1.Authority{
					Key: &v1alpha1.KeyRef{
						SecretRef: &corev1.SecretReference{
							Name: ccpKeySecretName,
						},
					}}),
				MarkCCPReady),
		}},
	}, {
		Name: "ClusterChartPolicy finalize, removes from configmap",
		Key:  testCCPKey,

		SkipNamespaceValidation: true,
		Objects: []runtime.Object{
			NewClusterChartPolicy(ccpName,
				WithCCPUID(ccpUID),
				WithCCPResourceVersion(ccpResourceVersion),
				WithCCPFinalizer,
				WithClusterChartPolicyDeletionTimestamp,
				WithChartPattern(v1alpha1.ChartPattern{
					Glob: chartGlob,
				}),
				WithCCPAuthority(v1alpha1.Authority{
					Key: &v1alpha1.KeyRef{
						Data: ccpValidPublicKeyData,
					}})),
			makeCCPConfigMap(),
		},
		WantPatches: []clientgotesting.PatchActionImpl{
			patchRemoveCCPFinalizers(system.Namespace(), ccpName),
			makeCCPPatch(removeCCPDataPatch),
		},
		WantEvents: []string{
			Eventf(corev1.EventTypeNormal, "FinalizerUpdate", `Updated "test-ccp" finalizers`),
		},
	}}

	logger := logtesting.TestLogger(t)
	table.Test(t, MakeFactory(func(ctx context.Context, listers *Listers, _ configmap.Watcher) controller.Reconciler {
		r := &Reconciler{
			secretlister:    listers.GetSecretLister(),
			configmaplister: listers.GetConfigMapLister(),
			kubeclient:      fakekubeclient.Get(ctx),
			tracker:         ctx.Value(TrackerKey).(tracker.Interface),
		}
		return clusterchartpolicy.NewReconciler(ctx, logger,
			fakecosignclient.Get(ctx), listers.GetClusterChartPolicyLister(),
			controller.GetEventRecorder(ctx),
			r)
	},
		false,
		logger,
		privKMSKey,
	))
}

func makeCCPConfigMap() *corev1.ConfigMap {
	return &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: system.Namespace(),
			Name:      config.ChartPoliciesConfigName,
		},
		Data: map[string]string{
			ccpName: `{"uid":"test-uid","resourceVersion":"0123456789","charts":[{"glob":"oci://ghcr.io/example/*"}],"authorities":[{"name":"authority-0","key":{"data":"-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAExB6+H6054/W1SJgs5JR6AJr6J35J\nRCTfQ5s1kD+hGMSE1rH7s46hmXEeyhnlRnaGF8eMU/SBJE/2NKPnxE7WzQ==\n-----END PUBLIC KEY-----"}}],"mode":"enforce"}`,
		},
	}
}

func makeDifferentCCPConfigMap() *corev1.ConfigMap {
	return &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: system.Namespace(),
			Name:      config.ChartPoliciesConfigName,
		},
		Data: map[string]string{
			ccpName: `{"uid":"test-uid","resourceVersion":"0123456789","charts":[{"glob":"oci://different/*"}],"authorities":[{"name":"authority-0","key":{"data":"different"}}],"mode":"enforce"}`,
		},
	}
}

func makeCCPPatch(patch string) clientgotesting.PatchActionImpl {
	return clientgotesting.PatchActionImpl{
		ActionImpl: clientgotesting.ActionImpl{
			Namespace: system.Namespace(),
		},
		Name:  config.ChartPoliciesConfigName,
		Patch: []byte(patch),
	}
}

func patchCCPFinalizers(namespace, name string) clientgotesting.PatchActionImpl {
	action := clientgotesting.PatchActionImpl{}
	action.Name = name
	action.Namespace = namespace
	patch := `{"metadata":{"finalizers":["clusterchartpolicies.policy.sigstore.dev"],"resourceVersion":"0123456789"}}`
	action.Patch = []byte(patch)
	return action
}

func patchRemoveCCPFinalizers(namespace, name string) clientgotesting.PatchActionImpl {
	action := clientgotesting.PatchActionImpl{}
	action.Name = name
	action.Namespace = namespace
	patch := `{"metadata":{"finalizers":[],"resourceVersion":"0123456789"}}`
	action.Patch = []byte(patch)
	return action
}

func makeSecret(name, data string) *corev1.Secret {
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: system.Namespace(),
			Name:      name,
		},
		Data: map[string][]byte{
			"publicKey": []byte(data),
		},
	}
}
