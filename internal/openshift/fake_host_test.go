// Copyright 2025-2026 Oakwood Commons
// SPDX-License-Identifier: Apache-2.0

package openshift

import (
	"context"
	"fmt"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"unsafe"

	sdkplugin "github.com/oakwood-commons/scafctl-plugin-sdk/plugin"
	"github.com/oakwood-commons/scafctl-plugin-sdk/plugin/proto"
	"github.com/oakwood-commons/scafctl-plugin-sdk/plugintest"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// allowedSecretPrefix independently encodes the host secret-store scope
// enforced for the openshift auth handler ("scafctl.auth.<handler>."). It is
// intentionally defined as a literal separate from keyPrefix so tests catch any
// drift in the production key prefix.
const allowedSecretPrefix = "scafctl.auth.openshift."

// allowedSecretPatternPrefix is the anchored, regex-escaped pattern prefix
// produced by HostServiceClient.ListSecretsByPrefix for keys within
// allowedSecretPrefix.
var allowedSecretPatternPrefix = "^" + regexp.QuoteMeta(allowedSecretPrefix)

// fakeHostService implements proto.HostServiceClient by delegating to
// plugintest.FakeHostService configured with strict host secret-store prefix
// scoping ("scafctl.auth.openshift."), name validation, and regex ListSecrets
// semantics.
type fakeHostService struct {
	server               *plugintest.FakeHostService
	mu                   sync.Mutex
	setSecretErr         error
	deleteSecretErr      error
	setSecretKeyErr      map[string]error
	deleteSecretKeyErr   map[string]error
	onBeforeDeleteSecret func(name string)
}

func newFakeHostService() *fakeHostService {
	f := &fakeHostService{
		setSecretKeyErr:    make(map[string]error),
		deleteSecretKeyErr: make(map[string]error),
	}
	srv, err := plugintest.NewFakeHostService(
		plugintest.WithAllowedSecretPrefix(allowedSecretPrefix),
		plugintest.WithSetSecretErrorFunc(func(_ context.Context, name, _ string) error {
			f.mu.Lock()
			defer f.mu.Unlock()
			if f.setSecretErr != nil {
				return f.setSecretErr
			}
			return f.setSecretKeyErr[name]
		}),
		plugintest.WithDeleteSecretErrorFunc(func(_ context.Context, name string) error {
			f.mu.Lock()
			hook := f.onBeforeDeleteSecret
			f.mu.Unlock()
			if hook != nil {
				hook(name)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if f.deleteSecretErr != nil {
				return f.deleteSecretErr
			}
			return f.deleteSecretKeyErr[name]
		}),
	)
	if err != nil {
		panic(fmt.Sprintf("newFakeHostService: %v", err))
	}
	f.server = srv
	return f
}

func (f *fakeHostService) setWriteError(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.setSecretErr = err
}

func (f *fakeHostService) setDeleteError(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deleteSecretErr = err
}

func (f *fakeHostService) setWriteErrorForKey(key string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err == nil {
		delete(f.setSecretKeyErr, key)
		return
	}
	f.setSecretKeyErr[key] = err
}

func (f *fakeHostService) setDeleteErrorForKey(key string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err == nil {
		delete(f.deleteSecretKeyErr, key)
		return
	}
	f.deleteSecretKeyErr[key] = err
}

// newFakeHostClient creates an sdkplugin.HostServiceClient backed by the fake by
// injecting it into the unexported "client" field.
func newFakeHostClient(fake *fakeHostService) *sdkplugin.HostServiceClient {
	hc := &sdkplugin.HostServiceClient{}
	field := reflect.ValueOf(hc).Elem().FieldByName("client")
	// Guard against SDK struct changes: if the unexported "client" field is
	// missing or not addressable, UnsafeAddr would panic with a cryptic
	// message. Fail with a clear explanation instead.
	if !field.IsValid() {
		panic("fake host client: SDK HostServiceClient has no \"client\" field; the SDK struct shape changed and this test injector needs updating")
	}
	if !field.CanAddr() {
		panic("fake host client: SDK HostServiceClient \"client\" field is not addressable; the SDK struct shape changed and this test injector needs updating")
	}
	//nolint:gosec // G103: intentional unsafe injection of a fake into an unexported field for testing
	ptr := unsafe.Pointer(field.UnsafeAddr())
	*(*proto.HostServiceClient)(ptr) = fake
	return hc
}

// hostContext returns a context carrying the fake host client.
func hostContext(fake *fakeHostService) context.Context {
	return sdkplugin.WithHostClient(context.Background(), newFakeHostClient(fake))
}

func (f *fakeHostService) GetSecret(ctx context.Context, in *proto.GetSecretRequest, _ ...grpc.CallOption) (*proto.GetSecretResponse, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return f.server.GetSecret(ctx, in)
}

func (f *fakeHostService) setBeforeDeleteHook(beforeDelete func(name string)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.onBeforeDeleteSecret = beforeDelete
}

func (f *fakeHostService) SetSecret(ctx context.Context, in *proto.SetSecretRequest, _ ...grpc.CallOption) (*proto.SetSecretResponse, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return f.server.SetSecret(ctx, in)
}

func (f *fakeHostService) DeleteSecret(ctx context.Context, in *proto.DeleteSecretRequest, _ ...grpc.CallOption) (*proto.DeleteSecretResponse, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return f.server.DeleteSecret(ctx, in)
}

func (f *fakeHostService) ListSecrets(ctx context.Context, in *proto.ListSecretsRequest, _ ...grpc.CallOption) (*proto.ListSecretsResponse, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// Reject unscoped patterns (including glob-style "*" patterns or prefixes
	// outside allowedSecretPrefix) so tests catch any regression away from
	// scoped ListSecretsByPrefix calls.
	if !strings.HasPrefix(in.GetPattern(), allowedSecretPatternPrefix) {
		return &proto.ListSecretsResponse{
			Error: fmt.Sprintf("access denied: secret list pattern %q outside allowed scope %q", in.GetPattern(), allowedSecretPrefix),
		}, nil
	}
	return f.server.ListSecrets(ctx, in)
}

func (f *fakeHostService) GetAuthIdentity(_ context.Context, _ *proto.GetAuthIdentityRequest, _ ...grpc.CallOption) (*proto.GetAuthIdentityResponse, error) {
	return &proto.GetAuthIdentityResponse{}, nil
}

func (f *fakeHostService) ListAuthHandlers(_ context.Context, _ *proto.ListAuthHandlersRequest, _ ...grpc.CallOption) (*proto.ListAuthHandlersResponse, error) {
	return &proto.ListAuthHandlersResponse{}, nil
}

func (f *fakeHostService) GetAuthToken(_ context.Context, _ *proto.GetAuthTokenRequest, _ ...grpc.CallOption) (*proto.GetAuthTokenResponse, error) {
	return &proto.GetAuthTokenResponse{}, nil
}

func (f *fakeHostService) GetAuthGroups(_ context.Context, _ *proto.GetAuthGroupsRequest, _ ...grpc.CallOption) (*proto.GetAuthGroupsResponse, error) {
	return &proto.GetAuthGroupsResponse{}, nil
}

func (f *fakeHostService) PromptAuthResponse(_ context.Context, _ *proto.PromptAuthResponseRequest, _ ...grpc.CallOption) (*proto.PromptAuthResponseResponse, error) {
	return nil, status.Error(codes.Unimplemented, "PromptAuthResponse not implemented")
}
