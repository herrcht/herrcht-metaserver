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
	CategorySkin       = "skin"
)

// Categories lists every avatar category in render order. New categories
// are appended so existing catalog positions stay stable.
var Categories = []string{
	CategoryBackground,
	CategoryHead,
	CategoryEyes,
	CategoryMouth,
	CategoryHeadgear,
	CategoryAccent,
	CategorySkin,
}

// Config is a combinatorial avatar selection: exactly one part ID per
// category. It is serialized as JSON in users.avatar_config. Rows written
// before the skin category existed omit it; ParseJSON and FromQuery fill
// the default tone so legacy data keeps rendering without a migration.
type Config struct {
	Background string `json:"background"`
	Head       string `json:"head"`
	Eyes       string `json:"eyes"`
	Mouth      string `json:"mouth"`
	Headgear   string `json:"headgear"`
	Accent     string `json:"accent"`
	Skin       string `json:"skin"`
}

// Part is one selectable avatar part. Color carries the fixed palette
// value for color-swatch categories (background, accent, skin) so the UI
// can render circular swatches without duplicating palette constants;
// it is empty for shape/face/headgear parts.
type Part struct {
	ID    string `json:"id"`
	Label string `json:"label"`
	Color string `json:"color,omitempty"`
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
	CategorySkin: {
		{ID: "porcelain", Label: "Porcelain"},
		{ID: "sand", Label: "Sand"},
		{ID: "honey", Label: "Honey"},
		{ID: "bronze", Label: "Bronze"},
		{ID: "umber", Label: "Umber"},
		{ID: "chestnut", Label: "Chestnut"},
		{ID: "cocoa", Label: "Cocoa"},
		{ID: "espresso", Label: "Espresso"},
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
	CategorySkin:       "Skin tone",
}

// Catalog returns the full part catalog in render order. It is safe to
// embed in web pages: it contains only server-controlled constants.
func Catalog() []Category {
	out := make([]Category, 0, len(Categories))
	for _, key := range Categories {
		parts := make([]Part, len(catalog[key]))
		for i, part := range catalog[key] {
			part.Color = partColor(key, part.ID)
			parts[i] = part
		}
		out = append(out, Category{
			Key:   key,
			Label: catalogLabels[key],
			Parts: parts,
		})
	}
	return out
}

// partColor returns the fixed palette color of a part, when it belongs to
// a color-swatch category.
func partColor(category, id string) string {
	switch category {
	case CategoryBackground:
		return backgrounds[id].base
	case CategoryAccent:
		return accentColors[id]
	case CategorySkin:
		return skinColors[id]
	default:
		return ""
	}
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
		Skin:       "sand",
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
		case CategorySkin:
			cfg.Skin = part.ID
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
	skin := cfg.Skin
	if skin == "" {
		// Configurations written before the skin category existed (and
		// literal zero values in older callers) render with the default
		// tone. Explicit empty wire values are rejected by ParseJSON and
		// FromQuery before reaching Validate.
		skin = Default().Skin
	}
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
		{CategorySkin, skin},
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
	// Decode through a wire shape so an absent skin field (legacy stored
	// rows) defaults to the catalog default, while an explicitly empty or
	// invalid skin value is still rejected.
	type wireConfig struct {
		Background string  `json:"background"`
		Head       string  `json:"head"`
		Eyes       string  `json:"eyes"`
		Mouth      string  `json:"mouth"`
		Headgear   string  `json:"headgear"`
		Accent     string  `json:"accent"`
		Skin       *string `json:"skin"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var wire wireConfig
	if err := dec.Decode(&wire); err != nil {
		if isUnknownFieldError(err) {
			return Config{}, fmt.Errorf("%w: unknown field in avatar config", ErrInvalidConfig)
		}
		return Config{}, fmt.Errorf("%w: malformed avatar config JSON", ErrInvalidConfig)
	}
	// Reject trailing JSON content (e.g. two concatenated objects).
	if dec.More() {
		return Config{}, fmt.Errorf("%w: trailing JSON content", ErrInvalidConfig)
	}
	cfg := Config{
		Background: wire.Background,
		Head:       wire.Head,
		Eyes:       wire.Eyes,
		Mouth:      wire.Mouth,
		Headgear:   wire.Headgear,
		Accent:     wire.Accent,
		Skin:       Default().Skin,
	}
	if wire.Skin != nil {
		if *wire.Skin == "" {
			return Config{}, fmt.Errorf("%w: unknown %s part", ErrInvalidConfig, CategorySkin)
		}
		cfg.Skin = *wire.Skin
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
// A legacy zero-value skin is normalized to the default tone so persisted
// payloads always carry the complete category set.
func MarshalJSONString(cfg Config) (string, error) {
	if cfg.Skin == "" {
		cfg.Skin = Default().Skin
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		return "", fmt.Errorf("avatar: marshal config: %w", err)
	}
	return string(data), nil
}

// FromQuery builds a configuration from URL query parameters. The original
// six category parameters are required; skin is optional for backward
// compatibility with older preview URLs, but an explicitly empty or
// unknown skin value is rejected.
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
	// Missing skin defaults to the catalog default for backward
	// compatibility with older preview URLs; an explicitly empty value is
	// rejected.
	skin := Default().Skin
	if values.Has(CategorySkin) {
		skin = values.Get(CategorySkin)
		if skin == "" {
			return Config{}, fmt.Errorf("%w: missing %q parameter", ErrInvalidConfig, CategorySkin)
		}
	}
	cfg := Config{
		Background: background,
		Head:       head,
		Eyes:       eyes,
		Mouth:      mouth,
		Headgear:   headgear,
		Accent:     accent,
		Skin:       skin,
	}
	if err := Validate(cfg); err != nil {
		return Config{}, err
	}
	return cfg, nil
}
