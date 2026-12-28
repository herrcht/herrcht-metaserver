package http

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/herrcht/herrcht-metaserver/internal/auth"
	"github.com/herrcht/herrcht-metaserver/internal/avatar"
	"github.com/herrcht/herrcht-metaserver/internal/domain"
)

// maxAccountBodyBytes bounds the JSON body of account mutations.
const maxAccountBodyBytes = 4096

// accountUpdateRequest is the strict wire shape of PATCH /api/v1/account.
// Unknown fields are rejected; every field is optional but at least one
// must be present.
type accountUpdateRequest struct {
	DisplayName       *string         `json:"display_name"`
	AvatarConfig      json.RawMessage `json:"avatar_config"`
	ThemePreference   *string         `json:"theme_preference"`
	PreferredLanguage *string         `json:"preferred_language"`
}

// accountUpdateHandler updates the display name and/or the combinatorial
// avatar configuration of the authenticated account. It is protected by
// the CSRF middleware in the router.
func accountUpdateHandler(svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		session, ok := auth.UserFromContext(r.Context())
		if !ok {
			WriteProblem(w, http.StatusUnauthorized, "Unauthorized",
				"Authentication is required.")
			return
		}
		var req accountUpdateRequest
		dec := json.NewDecoder(io.LimitReader(r.Body, maxAccountBodyBytes))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			WriteProblem(w, http.StatusBadRequest, "Invalid Request Body",
				"The request body must be a JSON object with optional display_name and avatar_config fields.")
			return
		}
		if dec.More() {
			WriteProblem(w, http.StatusBadRequest, "Invalid Request Body",
				"The request body must contain a single JSON object.")
			return
		}
		if req.DisplayName == nil && len(req.AvatarConfig) == 0 &&
			req.ThemePreference == nil && req.PreferredLanguage == nil {
			WriteProblem(w, http.StatusBadRequest, "Invalid Request Body",
				"At least one of display_name, avatar_config, theme_preference, or preferred_language must be provided.")
			return
		}

		// Load the current profile so omitted fields keep their values.
		current, err := svc.Profile(r.Context(), session.UserID)
		if err != nil {
			writeProfileError(w, err)
			return
		}
		update := auth.AccountUpdate{
			DisplayName:     current.DisplayName,
			AvatarConfig:    current.AvatarConfig,
			ThemePreference: current.ThemePreference,
			Language:        current.Language,
		}
		if req.DisplayName != nil {
			update.DisplayName = *req.DisplayName
		}
		if req.ThemePreference != nil {
			update.ThemePreference = *req.ThemePreference
		}
		if req.PreferredLanguage != nil {
			update.Language = *req.PreferredLanguage
		}
		if len(req.AvatarConfig) > 0 {
			cfg, err := avatar.ParseJSON(req.AvatarConfig)
			if err != nil {
				WriteProblem(w, http.StatusBadRequest, "Invalid Avatar Configuration",
					"The avatar_config must select exactly one catalog part per category.")
				return
			}
			update.AvatarConfig = cfg
		}

		profile, err := svc.UpdateAccount(r.Context(), session.UserID, update)
		if err != nil {
			switch {
			case errors.Is(err, auth.ErrUserNotFound):
				WriteProblem(w, http.StatusUnauthorized, "Unauthorized",
					"The account associated with this session no longer exists.")
			case errors.Is(err, auth.ErrInternal):
				WriteProblem(w, http.StatusInternalServerError, "Internal Server Error",
					"The server encountered an unexpected condition.")
			case errors.Is(err, avatar.ErrInvalidConfig):
				WriteProblem(w, http.StatusBadRequest, "Invalid Avatar Configuration",
					"The avatar_config must select exactly one catalog part per category.")
			case errors.Is(err, domain.ErrInvalidTheme):
				WriteProblem(w, http.StatusBadRequest, "Invalid Theme Preference",
					"The theme_preference must be one of light, dark, or system.")
			case errors.Is(err, domain.ErrInvalidLanguage):
				WriteProblem(w, http.StatusBadRequest, "Invalid Language",
					"The preferred_language must be one of the registered interface languages.")
			default:
				// The only remaining failure source is display-name
				// validation.
				WriteProblem(w, http.StatusBadRequest, "Invalid Display Name",
					"The display_name must be 1-40 characters of letters, digits, spaces, or - _ . '")
			}
			return
		}
		writeJSON(w, http.StatusOK, profileResponse(profile))
	}
}

// accountDeleteHandler deletes the authenticated account. Foreign key
// cascades remove its identities and refresh tokens; all auth cookies are
// cleared. It is protected by the CSRF middleware in the router.
func accountDeleteHandler(svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		session, ok := auth.UserFromContext(r.Context())
		if !ok {
			WriteProblem(w, http.StatusUnauthorized, "Unauthorized",
				"Authentication is required.")
			return
		}
		if err := svc.DeleteAccount(r.Context(), session.UserID); err != nil {
			if errors.Is(err, auth.ErrUserNotFound) {
				// Already gone: treat as success and clear stale cookies.
				for _, cookie := range svc.ClearCookies() {
					http.SetCookie(w, cookie)
				}
				w.WriteHeader(http.StatusNoContent)
				return
			}
			WriteProblem(w, http.StatusInternalServerError, "Internal Server Error",
				"The server encountered an unexpected condition.")
			return
		}
		for _, cookie := range svc.ClearCookies() {
			http.SetCookie(w, cookie)
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// identityUnlinkHandler removes one provider identity from the
// authenticated account. Removing the last remaining identity is rejected
// with 409 so accounts can never be orphaned. It is protected by the CSRF
// middleware in the router.
func identityUnlinkHandler(svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		session, ok := auth.UserFromContext(r.Context())
		if !ok {
			WriteProblem(w, http.StatusUnauthorized, "Unauthorized",
				"Authentication is required.")
			return
		}
		provider := r.PathValue("provider")
		if domain.ValidateProvider(provider) != nil {
			WriteProblem(w, http.StatusNotFound, "Not Found",
				"The requested resource does not exist.")
			return
		}
		err := svc.UnlinkProvider(r.Context(), session.UserID, provider)
		switch {
		case err == nil:
			w.WriteHeader(http.StatusNoContent)
		case errors.Is(err, auth.ErrLastIdentity):
			WriteProblem(w, http.StatusConflict, "Last Identity",
				"Link at least one other provider before removing this one.")
		case errors.Is(err, domain.ErrIdentityNotFound):
			WriteProblem(w, http.StatusNotFound, "Not Found",
				"The requested resource does not exist.")
		case errors.Is(err, auth.ErrUnknownProvider):
			WriteProblem(w, http.StatusNotFound, "Not Found",
				"The requested resource does not exist.")
		case errors.Is(err, auth.ErrUserNotFound):
			WriteProblem(w, http.StatusUnauthorized, "Unauthorized",
				"The account associated with this session no longer exists.")
		default:
			WriteProblem(w, http.StatusInternalServerError, "Internal Server Error",
				"The server encountered an unexpected condition.")
		}
	}
}
