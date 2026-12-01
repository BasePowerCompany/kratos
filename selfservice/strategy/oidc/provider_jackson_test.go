// Copyright © 2024 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package oidc_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/kratos/driver/config"
	"github.com/ory/kratos/pkg"
	"github.com/ory/kratos/selfservice/strategy/oidc"
	"github.com/ory/kratos/x/nosurfx"
	"github.com/ory/x/httprouterx"
)

func TestProviderJackson(t *testing.T) {
	_, reg := pkg.NewVeryFastRegistryWithoutDB(t)

	j := oidc.NewProviderJackson(&oidc.Configuration{
		Provider:  "jackson",
		IssuerURL: "https://www.jackson.com/oauth",
		AuthURL:   "https://www.jackson.com/oauth/auth",
		TokenURL:  "https://www.jackson.com/api/oauth/token",
		Mapper:    "file://./stub/hydra.schema.json",
		Scope:     []string{"email", "profile"},
		ID:        "some-id",
	}, reg)
	assert.NotNil(t, j)

	c, err := j.(oidc.OAuth2Provider).OAuth2(context.Background())
	require.NoError(t, err)

	assert.True(t, strings.HasSuffix(c.RedirectURL, "/self-service/methods/saml/callback/some-id"))
}

func TestSAMLCallbackRouteRegistered(t *testing.T) {
	conf, reg := pkg.NewFastRegistryWithMocks(t)
	conf.MustSet(context.Background(), config.ViperKeySelfServiceStrategyConfig+"."+string(oidc.NewStrategy(reg).ID())+".enabled", true)
	conf.MustSet(context.Background(), config.ViperKeySelfServiceErrorUI, "https://www.ory.sh/error")

	router := httprouterx.NewTestRouterPublic(t)
	csrf := nosurfx.NewTestCSRFHandler(router, reg)
	reg.WithCSRFHandler(csrf)
	oidc.NewStrategy(reg).RegisterPublicRoutes(router)

	t.Run("GET routes to oidc callback handler instead of 404", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/self-service/methods/saml/callback/duke-saml", nil)
		csrf.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusSeeOther, rec.Code)
		assert.Contains(t, rec.Header().Get("Location"), "https://www.ory.sh/error?id=")
	})

	t.Run("POST bypasses CSRF and redirects to GET preserving query params", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/self-service/methods/saml/callback/duke-saml", strings.NewReader("code=abc&state=xyz"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		csrf.ServeHTTP(rec, req)
		require.Equal(t, http.StatusFound, rec.Code)
		location := rec.Header().Get("Location")
		assert.Contains(t, location, "/self-service/methods/saml/callback/duke-saml")
		assert.Contains(t, location, "code=abc")
		assert.Contains(t, location, "state=xyz")
	})
}
