package http

import (
	"errors"
	"net/http"

	"github.com/herrcht/herrcht-metaserver/internal/auth"
	"github.com/herrcht/herrcht-metaserver/internal/domain"
)

// authLoginHandler starts the provider authorization flow: it validates the
// provider and the return_to parameter, stores the encrypted OAuth
// transaction in a short-lived cookie, and redirects to the provider.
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

// authCallbackHandler completes the provider authorization flow: it
// validates the OAuth transaction, enforces the provider's verified-account
// check, upserts the minimal user profile, issues the encrypted session
// cookies, and redirects back to the validated return path.
func authCallbackHandler(svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		provider := r.PathValue("provider")
		if domain.ValidateProvider(provider) != nil {
			WriteProblem(w, http.StatusNotFound, "Not Found",
				"The requested resource does not exist.")
			return
		}
		txCookie, _ := r.Cookie(auth.TxCookieName)
		result, err := svc.CompleteLogin(r.Context(), provider, r.URL.Query(), txCookie)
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
		if result.SessionCookie != nil {
			http.SetCookie(w, result.SessionCookie)
		}
		if result.CSRFCookie != nil {
			http.SetCookie(w, result.CSRFCookie)
		}
		http.Redirect(w, r, result.Redirect, http.StatusFound)
	}
}

// authLogoutHandler clears all auth cookies after a best-effort provider
// revocation. It is protected by the CSRF middleware in the router.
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

// authMeHandler returns the minimal profile of the authenticated user, as
// injected by the auth middleware.
func authMeHandler(w http.ResponseWriter, r *http.Request) {
	session, ok := auth.UserFromContext(r.Context())
	if !ok {
		WriteProblem(w, http.StatusUnauthorized, "Unauthorized",
			"Authentication is required.")
		return
	}
	var avatar any // null when the profile has no avatar
	if session.AvatarURL != "" {
		avatar = session.AvatarURL
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id":           session.UserID,
		"provider":     session.Provider,
		"display_name": session.DisplayName,
		"avatar_url":   avatar,
	})
}
