// Package avatar implements the deterministic combinatorial SVG avatar
// system. There are no file uploads and no external provider avatar URLs:
// an avatar is a small JSON configuration selecting one part per category
// from a fixed, server-defined catalog, and the SVG is rendered
// deterministically from those catalog constants. User input never reaches
// the rendered markup, so injection is structurally impossible.
package avatar

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
)

// Category keys of the avatar configuration. The JSON field order of
// Config mirrors this order.
const (
	CategoryBackground = "background"
	CategoryHead       = "head"
	CategoryEyes       = "eyes"
	CategoryMouth      = "mouth"
	CategoryHeadgear   = "headgear"
	CategoryAccent     = "accent"
)

// Categories lists every avatar category in render order.
var Categories = []string{
	CategoryBackground,
	CategoryHead,
	CategoryEyes,
	CategoryMouth,
	CategoryHeadgear,
	CategoryAccent,
}

// Config is a combinatorial avatar selection: exactly one part ID per
// category. It is serialized as JSON in users.avatar_config.
type Config struct {
	Background string `json:"background"`
	Head       string `json:"head"`
	Eyes       string `json:"eyes"`
	Mouth      string `json:"mouth"`
	Headgear   string `json:"headgear"`
	Accent     string `json:"accent"`
}

// Part is one selectable avatar part.
type Part struct {
	ID    string `json:"id"`
	Label string `json:"label"`
}

// Category describes a configurable category and its allowed parts, used
// to drive the web UI selector.
type Category struct {
	Key   string `json:"key"`
	Label string `json:"label"`
	Parts []Part `json:"parts"`
}

// catalog is the fixed, server-defined part catalog. Every part ID used
// anywhere in the system (database values, API payloads, query parameters)
// must exist here; unknown keys or values are rejected by Validate and
// ParseJSON.
var catalog = map[string][]Part{
	CategoryBackground: {
		{ID: "midnight", Label: "Midnight"},
		{ID: "dusk", Label: "Dusk"},
		{ID: "aurora", Label: "Aurora dots"},
		{ID: "ember", Label: "Ember stripes"},
		{ID: "meadow", Label: "Meadow dots"},
		{ID: "ocean", Label: "Ocean rings"},
		{ID: "paper", Label: "Paper"},
		{ID: "nebula", Label: "Nebula rings"},
	},
	CategoryHead: {
		{ID: "circle", Label: "Circle"},
		{ID: "rounded", Label: "Rounded"},
		{ID: "shield", Label: "Shield"},
		{ID: "hex", Label: "Hexagon"},
		{ID: "square", Label: "Square"},
		{ID: "pill", Label: "Pill"},
	},
	CategoryEyes: {
		{ID: "dots", Label: "Dots"},
		{ID: "happy", Label: "Happy"},
		{ID: "wink", Label: "Wink"},
		{ID: "sleepy", Label: "Sleepy"},
		{ID: "spark", Label: "Sparkle"},
		{ID: "wide", Label: "Wide"},
	},
	CategoryMouth: {
		{ID: "smile", Label: "Smile"},
		{ID: "grin", Label: "Grin"},
		{ID: "neutral", Label: "Neutral"},
		{ID: "open", Label: "Open"},
		{ID: "cat", Label: "Cat"},
		{ID: "smirk", Label: "Smirk"},
	},
	CategoryHeadgear: {
		{ID: "none", Label: "None"},
		{ID: "cap", Label: "Cap"},
		{ID: "crown", Label: "Crown"},
		{ID: "headphones", Label: "Headphones"},
		{ID: "antenna", Label: "Antenna"},
		{ID: "bandana", Label: "Bandana"},
		{ID: "beanie", Label: "Beanie"},
	},
	CategoryAccent: {
		{ID: "teal", Label: "Teal"},
		{ID: "coral", Label: "Coral"},
		{ID: "amber", Label: "Amber"},
		{ID: "violet", Label: "Violet"},
		{ID: "sky", Label: "Sky"},
		{ID: "lime", Label: "Lime"},
		{ID: "rose", Label: "Rose"},
		{ID: "slate", Label: "Slate"},
	},
}

// catalogLabels maps category keys to their human-readable labels.
var catalogLabels = map[string]string{
	CategoryBackground: "Background",
	CategoryHead:       "Shape",
	CategoryEyes:       "Eyes",
	CategoryMouth:      "Mouth",
	CategoryHeadgear:   "Headgear",
	CategoryAccent:     "Accent",
}

// Catalog returns the full part catalog in render order. It is safe to
// embed in web pages: it contains only server-controlled constants.
func Catalog() []Category {
	out := make([]Category, 0, len(Categories))
	for _, key := range Categories {
		out = append(out, Category{
			Key:   key,
			Label: catalogLabels[key],
			Parts: append([]Part(nil), catalog[key]...),
		})
	}
	return out
}

// Combinations reports the number of unique avatars the catalog can
// produce (the product of the category sizes).
func Combinations() int {
	n := 1
	for _, key := range Categories {
		n *= len(catalog[key])
	}
	return n
}

// Default returns the default avatar assigned to new accounts and to rows
// migrated from the legacy schema.
func Default() Config {
	return Config{
		Background: "aurora",
		Head:       "circle",
		Eyes:       "happy",
		Mouth:      "smile",
		Headgear:   "none",
		Accent:     "teal",
	}
}

// Random returns a uniformly random valid configuration built from the
// catalog, used when new accounts are created.
func Random() (Config, error) {
	var cfg Config
	for _, key := range Categories {
		parts := catalog[key]
		idx, rerr := randIndex(len(parts))
		if rerr != nil {
			return Config{}, rerr
		}
		part := parts[idx]
		switch key {
		case CategoryBackground:
			cfg.Background = part.ID
		case CategoryHead:
			cfg.Head = part.ID
		case CategoryEyes:
			cfg.Eyes = part.ID
		case CategoryMouth:
			cfg.Mouth = part.ID
		case CategoryHeadgear:
			cfg.Headgear = part.ID
		case CategoryAccent:
			cfg.Accent = part.ID
		}
	}
	return cfg, nil
}

// randIndex returns a uniform random index in [0, n) using crypto/rand.
func randIndex(n int) (int, error) {
	if n <= 0 {
		return 0, errors.New("avatar: empty category")
	}
	// Rejection sampling to avoid modulo bias: bytes at or above the
	// largest multiple of n that fits in a byte are rejected. When n
	// divides 256 (e.g. the 8-part categories) every byte is accepted.
	limit := 256 - 256%n
	for {
		var b [1]byte
		if _, err := rand.Read(b[:]); err != nil {
			return 0, fmt.Errorf("avatar: read random bytes: %w", err)
		}
		if int(b[0]) < limit {
			return int(b[0]) % n, nil
		}
	}
}

// ErrInvalidConfig indicates a configuration with an unknown key or a part
// ID that is not in the catalog.
var ErrInvalidConfig = errors.New("avatar: invalid avatar configuration")

// Validate checks that every category selects a part ID present in the
// catalog. Unknown keys cannot appear here (they are rejected during JSON
// decoding); Validate only polices the values.
func Validate(cfg Config) error {
	checks := []struct {
		key   string
		value string
	}{
		{CategoryBackground, cfg.Background},
		{CategoryHead, cfg.Head},
		{CategoryEyes, cfg.Eyes},
		{CategoryMouth, cfg.Mouth},
		{CategoryHeadgear, cfg.Headgear},
		{CategoryAccent, cfg.Accent},
	}
	for _, check := range checks {
		if !hasPart(check.key, check.value) {
			// The invalid value is deliberately not echoed: it is
			// caller-controlled input that could end up in logs or API
			// responses.
			return fmt.Errorf("%w: unknown %s part", ErrInvalidConfig, check.key)
		}
	}
	return nil
}

// hasPart reports whether the catalog for the category contains the part.
func hasPart(category, partID string) bool {
	for _, p := range catalog[category] {
		if p.ID == partID {
			return true
		}
	}
	return false
}

// ParseJSON strictly decodes an avatar configuration from JSON. Unknown
// fields and out-of-catalog part IDs are rejected with ErrInvalidConfig.
// Raw client input is never echoed back in the error.
func ParseJSON(data []byte) (Config, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var cfg Config
	if err := dec.Decode(&cfg); err != nil {
		if isUnknownFieldError(err) {
			return Config{}, fmt.Errorf("%w: unknown field in avatar config", ErrInvalidConfig)
		}
		return Config{}, fmt.Errorf("%w: malformed avatar config JSON", ErrInvalidConfig)
	}
	// Reject trailing JSON content (e.g. two concatenated objects).
	if dec.More() {
		return Config{}, fmt.Errorf("%w: trailing JSON content", ErrInvalidConfig)
	}
	if err := Validate(cfg); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// isUnknownFieldError detects the unknown-field error returned by
// json.Decoder with DisallowUnknownFields across Go versions.
func isUnknownFieldError(err error) bool {
	return err != nil && bytes.Contains([]byte(err.Error()), []byte("unknown field"))
}

// MarshalJSONString encodes the configuration as compact JSON for storage.
func MarshalJSONString(cfg Config) (string, error) {
	data, err := json.Marshal(cfg)
	if err != nil {
		return "", fmt.Errorf("avatar: marshal config: %w", err)
	}
	return string(data), nil
}

// FromQuery builds a configuration from URL query parameters. Every one of
// the six category parameters must be present and valid.
func FromQuery(values url.Values) (Config, error) {
	get := func(key string) (string, error) {
		v := values.Get(key)
		if v == "" {
			return "", fmt.Errorf("%w: missing %q parameter", ErrInvalidConfig, key)
		}
		return v, nil
	}
	background, err := get(CategoryBackground)
	if err != nil {
		return Config{}, err
	}
	head, err := get(CategoryHead)
	if err != nil {
		return Config{}, err
	}
	eyes, err := get(CategoryEyes)
	if err != nil {
		return Config{}, err
	}
	mouth, err := get(CategoryMouth)
	if err != nil {
		return Config{}, err
	}
	headgear, err := get(CategoryHeadgear)
	if err != nil {
		return Config{}, err
	}
	accent, err := get(CategoryAccent)
	if err != nil {
		return Config{}, err
	}
	cfg := Config{
		Background: background,
		Head:       head,
		Eyes:       eyes,
		Mouth:      mouth,
		Headgear:   headgear,
		Accent:     accent,
	}
	if err := Validate(cfg); err != nil {
		return Config{}, err
	}
	return cfg, nil
}
