package http

import (
	"errors"
	"net/http"

	"github.com/herrcht/herrcht-metaserver/internal/auth"
	"github.com/herrcht/herrcht-metaserver/internal/avatar"
	"github.com/herrcht/herrcht-metaserver/internal/domain"
)

// Avatar caching policy. Both endpoints serve deterministic, injection-free
// SVGs built exclusively from catalog constants:
//
//   - the preview endpoint is fully determined by its query parameters and
//     may be cached aggressively (immutable);
//   - the per-account endpoint changes only when the owner saves a new
//     configuration, so a short shared cache is used instead.
const (
	avatarPreviewCacheControl   = "public, max-age=86400, immutable"
	avatarUserCacheControl      = "public, max-age=300"
	avatarContentSecurityPolicy = "default-src 'none'; style-src 'unsafe-inline'"
)

// avatarPreviewHandler renders an avatar from validated query parameters
// (background, head, eyes, mouth, headgear, accent, and optional skin for
// legacy URLs). Unknown or missing parts are rejected with 400; the
// response carries a strict CSP so the SVG can never script or exfiltrate
// anything.
func avatarPreviewHandler(w http.ResponseWriter, r *http.Request) {
	cfg, err := avatar.FromQuery(r.URL.Query())
	if err != nil {
		WriteProblem(w, http.StatusBadRequest, "Invalid Avatar Configuration",
			"Provide every avatar parameter (background, head, eyes, mouth, headgear, accent) with catalog part IDs; skin is optional and defaults to sand.")
		return
	}
	writeAvatarSVG(w, cfg, avatarPreviewCacheControl)
}

// avatarUserHandler renders the stored avatar of an account. The user ID
// is a path parameter; unknown accounts answer 404.
func avatarUserHandler(svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		userID := r.PathValue("userID")
		if !domain.IsValidUserID(userID) {
			WriteProblem(w, http.StatusNotFound, "Not Found",
				"The requested resource does not exist.")
			return
		}
		cfg, err := svc.UserAvatarConfig(r.Context(), userID)
		if err != nil {
			if errors.Is(err, auth.ErrUserNotFound) {
				// This endpoint is public and session-less: an unknown
				// account is a plain 404, not an auth failure.
				WriteProblem(w, http.StatusNotFound, "Not Found",
					"The requested resource does not exist.")
				return
			}
			WriteProblem(w, http.StatusInternalServerError, "Internal Server Error",
				"The server encountered an unexpected condition.")
			return
		}
		writeAvatarSVG(w, cfg, avatarUserCacheControl)
	}
}

// writeAvatarSVG renders the configuration and writes it as an SVG image
// response with a strict content-security policy and safe caching headers.
func writeAvatarSVG(w http.ResponseWriter, cfg avatar.Config, cacheControl string) {
	svg, err := avatar.Render(cfg)
	if err != nil {
		// Rendering validates first; this is unreachable for parsed input.
		WriteProblem(w, http.StatusInternalServerError, "Internal Server Error",
			"The server encountered an unexpected condition.")
		return
	}
	w.Header().Set("Content-Type", "image/svg+xml")
	w.Header().Set("Content-Security-Policy", avatarContentSecurityPolicy)
	w.Header().Set("Cache-Control", cacheControl)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(svg)
}
