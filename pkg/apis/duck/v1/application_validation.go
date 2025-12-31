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

package v1

import (
	"context"

	"knative.dev/pkg/apis"
)

// ApplicationValidator is a callback to validate an Application.
type ApplicationValidator func(context.Context, *Application) *apis.FieldError

// Validate implements apis.Validatable
func (a *Application) Validate(ctx context.Context) *apis.FieldError {
	if av := GetApplicationValidator(ctx); av != nil {
		return av(ctx, a)
	}
	return nil
}

// avKey is used for associating an ApplicationValidator with a context.Context
type avKey struct{}

// WithApplicationValidator returns a context with the ApplicationValidator attached.
func WithApplicationValidator(ctx context.Context, av ApplicationValidator) context.Context {
	return context.WithValue(ctx, avKey{}, av)
}

// GetApplicationValidator extracts the ApplicationValidator from the context.
func GetApplicationValidator(ctx context.Context) ApplicationValidator {
	untyped := ctx.Value(avKey{})
	if untyped == nil {
		return nil
	}
	return untyped.(ApplicationValidator)
}
