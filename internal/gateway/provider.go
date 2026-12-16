package gateway

import (
	"context"
	"net/http"

	sdkaccess "github.com/router-for-me/CLIProxyAPI/v8/sdk/access"
)

// AccessProviderType is the access provider id the gateway registers.
const AccessProviderType = "gateway"

// principalPrefix starts the principal string the core sees for gateway
// keys. It never contains the secret.
const principalPrefix = "gw:"

// Principal is what the gateway middleware learned about an authenticated
// request. It travels in the request context, which clients cannot set.
type Principal struct {
	Key *Key
	// Model is the model named by the request, if it could be read.
	Model string
	// Body is the buffered request body when the middleware had to read it.
	Body []byte

	// Combo is the combo the request named, if any.
	Combo string

	admission *Admission
	hold      *hold
}

type principalCtxKey struct{}

func withPrincipal(ctx context.Context, p *Principal) context.Context {
	return context.WithValue(ctx, principalCtxKey{}, p)
}

func principalFromContext(ctx context.Context) *Principal {
	if ctx == nil {
		return nil
	}
	p, _ := ctx.Value(principalCtxKey{}).(*Principal)
	return p
}

// PrincipalFromContext returns the gateway principal for a request, if any.
func PrincipalFromContext(ctx context.Context) *Principal { return principalFromContext(ctx) }

// accessProvider hands the middleware's decision to CLIProxyAPI's own auth
// layer. It never looks at headers itself: a request is only accepted here if
// the gateway middleware already verified a key and stored the principal.
type accessProvider struct{}

func (accessProvider) Identifier() string { return AccessProviderType }

func (accessProvider) Authenticate(_ context.Context, r *http.Request) (*sdkaccess.Result, *sdkaccess.AuthError) {
	if r == nil {
		return nil, sdkaccess.NewNotHandledError()
	}
	p := principalFromContext(r.Context())
	if p == nil || p.Key == nil {
		return nil, sdkaccess.NewNotHandledError()
	}
	return &sdkaccess.Result{
		Provider:  AccessProviderType,
		Principal: principalPrefix + p.Key.ID,
		Metadata: map[string]string{
			"gateway_key_id":   p.Key.ID,
			"gateway_key_name": p.Key.Name,
		},
	}, nil
}
