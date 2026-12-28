package http

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/herrcht/herrcht-metaserver/internal/auth"
	"github.com/herrcht/herrcht-metaserver/internal/domain"
)

// authLoginHandler starts the unauthenticated provider authorization flow:
// it validates the provider and the return_to parameter, stores the
// encrypted OAuth transaction in a short-lived cookie, and redirects to
// the provider.
func authLoginHandler(svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		provider := r.PathValue("provider")
		if domain.ValidateProvider(provider) != nil {
			WriteProblem(w, http.StatusNotFound, "Not Found",
				"The requested resource does not exist.")
			return
		}
		if !svc.Enabled(provider) {
			WriteProblem(w, http.StatusNotImplemented, "Provider Not Configured",
				"The requested authentication provider is not configured on this server.")
			return
		}
		returnTo, err := domain.ValidateReturnTo(r.URL.Query().Get("return_to"))
		if err != nil {
			WriteProblem(w, http.StatusBadRequest, "Invalid return_to",
				"The return_to parameter must be a relative path within this site.")
			return
		}
		authURL, cookie, err := svc.BeginLogin(r.Context(), provider, returnTo)
		if err != nil {
			WriteProblem(w, http.StatusBadGateway, "Provider Unavailable",
				"The authentication provider could not be reached.")
			return
		}
		http.SetCookie(w, cookie)
		http.Redirect(w, r, authURL, http.StatusFound)
	}
}

// authLinkHandler starts the authenticated provider-linking flow: the
// external identity proven by the callback is attached to the currently
// authenticated account. It requires a valid session.
func authLinkHandler(svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		provider := r.PathValue("provider")
		if domain.ValidateProvider(provider) != nil {
			WriteProblem(w, http.StatusNotFound, "Not Found",
				"The requested resource does not exist.")
			return
		}
		if !svc.Enabled(provider) {
			WriteProblem(w, http.StatusNotImplemented, "Provider Not Configured",
				"The requested authentication provider is not configured on this server.")
			return
		}
		session, ok := auth.UserFromContext(r.Context())
		if !ok {
			WriteProblem(w, http.StatusUnauthorized, "Unauthorized",
				"Linking a provider requires an authenticated account.")
			return
		}
		authURL, cookie, err := svc.BeginLink(r.Context(), session.UserID, provider)
		if err != nil {
			if errors.Is(err, auth.ErrUserNotFound) {
				WriteProblem(w, http.StatusUnauthorized, "Unauthorized",
					"Authentication is required or has expired.")
				return
			}
			WriteProblem(w, http.StatusBadGateway, "Provider Unavailable",
				"The authentication provider could not be reached.")
			return
		}
		http.SetCookie(w, cookie)
		http.Redirect(w, r, authURL, http.StatusFound)
	}
}

// authCallbackHandler completes the provider authorization flow for both
// intents (login and link): it validates the OAuth transaction, enforces
// the provider's verified-account check, registers or loads the internal
// account (login), attaches the identity (link), issues the internal
// credential cookies, and redirects onward.
func authCallbackHandler(svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		provider := r.PathValue("provider")
		if domain.ValidateProvider(provider) != nil {
			WriteProblem(w, http.StatusNotFound, "Not Found",
				"The requested resource does not exist.")
			return
		}
		txCookie, _ := r.Cookie(auth.TxCookieName)
		result, err := svc.CompleteCallback(r.Context(), provider, r.URL.Query(), txCookie)
		// The transaction cookie is always consumed, success or failure.
		for _, cookie := range result.ClearCookies {
			http.SetCookie(w, cookie)
		}
		if err != nil {
			switch {
			case errors.Is(err, auth.ErrInvalidState):
				WriteProblem(w, http.StatusBadRequest, "Invalid Authentication Request",
					"The OAuth state or PKCE verifier is missing or mismatched.")
			case errors.Is(err, auth.ErrInternal):
				WriteProblem(w, http.StatusInternalServerError, "Internal Server Error",
					"The server encountered an unexpected condition.")
			default:
				WriteProblem(w, http.StatusBadGateway, "Provider Unavailable",
					"The authentication provider could not be reached.")
			}
			return
		}
		if result.AccessCookie != nil {
			http.SetCookie(w, result.AccessCookie)
		}
		if result.RefreshCookie != nil {
			http.SetCookie(w, result.RefreshCookie)
		}
		if result.CSRFCookie != nil {
			http.SetCookie(w, result.CSRFCookie)
		}
		http.Redirect(w, r, result.Redirect, http.StatusFound)
	}
}

// authLogoutHandler revokes the current refresh token and clears all auth
// cookies. It is protected by the CSRF middleware in the router.
func authLogoutHandler(svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cookies, err := svc.Logout(r.Context(), r)
		if err != nil {
			WriteProblem(w, http.StatusInternalServerError, "Internal Server Error",
				"The server encountered an unexpected condition.")
			return
		}
		for _, cookie := range cookies {
			http.SetCookie(w, cookie)
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// authMeHandler returns the profile of the authenticated user, as injected
// by the auth middleware: the internal ID, the editable display name, the
// combinatorial avatar configuration, the deterministic avatar URL, the
// linked providers, the global roles, and the effective permissions (so
// the UI knows which admin controls to render).
func authMeHandler(svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		session, ok := auth.UserFromContext(r.Context())
		if !ok {
			WriteProblem(w, http.StatusUnauthorized, "Unauthorized",
				"Authentication is required.")
			return
		}
		profile, err := svc.Profile(r.Context(), session.UserID)
		if err != nil {
			writeProfileError(w, err)
			return
		}
		roles, err := svc.UserRoles(r.Context(), session.UserID)
		if err != nil {
			writeProfileError(w, err)
			return
		}
		permissions, err := svc.EffectivePermissions(r.Context(), session.UserID)
		if err != nil {
			writeProfileError(w, err)
			return
		}
		roleList := make([]map[string]any, 0, len(roles))
		for _, role := range roles {
			roleList = append(roleList, map[string]any{
				"code": role.RoleCode,
				"name": role.RoleName,
			})
		}
		body := profileResponse(profile)
		body["roles"] = roleList
		body["permissions"] = permissions
		writeJSON(w, http.StatusOK, body)
	}
}

// profileResponse is the wire shape of an account profile.
func profileResponse(profile *auth.ProfileView) map[string]any {
	return map[string]any{
		"id":                 profile.UserID,
		"display_name":       profile.DisplayName,
		"avatar_config":      profile.AvatarConfig,
		"avatar_url":         "/api/v1/avatars/" + strconv.FormatInt(profile.UserID, 10),
		"linked_providers":   profile.LinkedProviders,
		"theme_preference":   profile.ThemePreference,
		"preferred_language": profile.Language,
	}
}

// writeProfileError maps profile-loading failures onto HTTP responses. It
// is used by session-bound handlers only; the public avatar endpoint maps
// its errors separately.
func writeProfileError(w http.ResponseWriter, err error) {
	if errors.Is(err, auth.ErrUserNotFound) {
		WriteProblem(w, http.StatusUnauthorized, "Unauthorized",
			"The account associated with this session no longer exists.")
		return
	}
	WriteProblem(w, http.StatusInternalServerError, "Internal Server Error",
		"The server encountered an unexpected condition.")
}
