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
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/tools/cache"
	kubeclient "knative.dev/pkg/client/injection/kube/client"
	"knative.dev/pkg/configmap"
	"knative.dev/pkg/controller"
	"knative.dev/pkg/logging"

	pkgreconciler "knative.dev/pkg/reconciler"
	"knative.dev/pkg/system"

	"github.com/sigstore/policy-controller/pkg/apis/config"
	clusterchartpolicyinformer "github.com/sigstore/policy-controller/pkg/client/injection/informers/policy/v1alpha1/clusterchartpolicy"
	clusterchartpolicyreconciler "github.com/sigstore/policy-controller/pkg/client/injection/reconciler/policy/v1alpha1/clusterchartpolicy"
	cminformer "knative.dev/pkg/injection/clients/namespacedkube/informers/core/v1/configmap"
	secretinformer "knative.dev/pkg/injection/clients/namespacedkube/informers/core/v1/secret"
)

// This is what the default finalizer name is, but make it explicit so we can
// use it in tests as well.
const finalizerName = "clusterchartpolicies.policy.sigstore.dev"

type chartPolicyResyncPeriodKey struct{}

// NewController creates a Reconciler and returns the result of NewImpl.
func NewController(
	ctx context.Context,
	_ configmap.Watcher,
) *controller.Impl {
	clusterchartpolicyInformer := clusterchartpolicyinformer.Get(ctx)
	secretInformer := secretinformer.Get(ctx)
	configMapInformer := cminformer.Get(ctx)

	r := &Reconciler{
		secretlister:    secretInformer.Lister(),
		configmaplister: configMapInformer.Lister(),
		kubeclient:      kubeclient.Get(ctx),
	}
	impl := clusterchartpolicyreconciler.NewImpl(ctx, r, func(_ *controller.Impl) controller.Options {
		return controller.Options{FinalizerName: finalizerName}
	})
	r.tracker = impl.Tracker

	if _, err := clusterchartpolicyInformer.Informer().AddEventHandler(controller.HandleAll(impl.Enqueue)); err != nil {
		logging.FromContext(ctx).Warnf("Failed clusterchartpolicyInformer AddEventHandler() %v", err)
	}

	if _, err := secretInformer.Informer().AddEventHandler(controller.HandleAll(
		controller.EnsureTypeMeta(
			r.tracker.OnChanged,
			corev1.SchemeGroupVersion.WithKind("Secret"),
		),
	)); err != nil {
		logging.FromContext(ctx).Warnf("Failed secretInformer AddEventHandler() %v", err)
	}

	if _, err := configMapInformer.Informer().AddEventHandler(controller.HandleAll(
		controller.EnsureTypeMeta(
			r.tracker.OnChanged,
			corev1.SchemeGroupVersion.WithKind("ConfigMap"),
		),
	)); err != nil {
		logging.FromContext(ctx).Warnf("Failed configMapInformer AddEventHandler() %v", err)
	}

	// When the underlying ConfigMap changes, perform a global resync on
	// ClusterChartPolicies to make sure their state is correctly reflected
	// in the ConfigMap.
	grCb := func(_ interface{}) {
		logging.FromContext(ctx).Info("Doing a global resync on ClusterChartPolicies due to ConfigMap changing or resync period.")
		impl.GlobalResync(clusterchartpolicyInformer.Informer())
	}
	// Resync on only ConfigMap changes that pertain to the one I care about
	// or after a resync period.
	if _, err := configMapInformer.Informer().AddEventHandlerWithResyncPeriod(cache.FilteringResourceEventHandler{
		FilterFunc: pkgreconciler.ChainFilterFuncs(
			pkgreconciler.NamespaceFilterFunc(system.Namespace()),
			pkgreconciler.NameFilterFunc(config.ChartPoliciesConfigName)),
		Handler: controller.HandleAll(grCb),
	}, FromContextOrDefaults(ctx)); err != nil {
		logging.FromContext(ctx).Warnf("Failed configMapInformer AddEventHandlerWithResyncPeriod() %v", err)
	}

	return impl
}

func ToContext(ctx context.Context, duration time.Duration) context.Context {
	return context.WithValue(ctx, chartPolicyResyncPeriodKey{}, duration)
}

// FromContextOrDefaults returns a stored chartPolicyResyncPeriod if attached.
// If not found, it returns a default duration
func FromContextOrDefaults(ctx context.Context) time.Duration {
	x, ok := ctx.Value(chartPolicyResyncPeriodKey{}).(time.Duration)
	if ok {
		return x
	}
	return controller.DefaultResyncPeriod
}
