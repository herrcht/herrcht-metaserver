package avatar

import (
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"net/url"
	"strings"
	"testing"
)

// assertWellFormedSVG parses the whole document and verifies the root
// element is <svg>.
func assertWellFormedSVG(svg []byte) error {
	dec := xml.NewDecoder(strings.NewReader(string(svg)))
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	start, ok := tok.(xml.StartElement)
	if !ok || start.Name.Local != "svg" {
		return errors.New("root element is not <svg>")
	}
	for {
		if _, err := dec.Token(); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}

func TestCatalogShape(t *testing.T) {
	catalog := Catalog()
	if len(catalog) != len(Categories) {
		t.Fatalf("Catalog() has %d categories, want %d", len(catalog), len(Categories))
	}
	product := 1
	for i, category := range catalog {
		if category.Key != Categories[i] {
			t.Errorf("category %d key = %q, want %q", i, category.Key, Categories[i])
		}
		if category.Label == "" {
			t.Errorf("category %q has no label", category.Key)
		}
		if len(category.Parts) == 0 {
			t.Fatalf("category %q has no parts", category.Key)
		}
		seen := make(map[string]bool, len(category.Parts))
		for _, part := range category.Parts {
			if part.ID == "" || part.Label == "" {
				t.Errorf("category %q has a part without ID or label: %+v", category.Key, part)
			}
			switch category.Key {
			case CategoryBackground, CategoryAccent, CategorySkin:
				if !strings.HasPrefix(part.Color, "#") {
					t.Errorf("category %q part %q is missing its swatch color: %+v", category.Key, part.ID, part)
				}
			default:
				if part.Color != "" {
					t.Errorf("category %q part %q unexpectedly has a color: %q", category.Key, part.ID, part.Color)
				}
			}
			if seen[part.ID] {
				t.Errorf("category %q has duplicate part ID %q", category.Key, part.ID)
			}
			seen[part.ID] = true
		}
		product *= len(category.Parts)
	}
	if got := Combinations(); got != product {
		t.Errorf("Combinations() = %d, want %d", got, product)
	}
	// The catalog must allow a meaningful number of unique avatars.
	if product < 1000 {
		t.Errorf("catalog produces only %d combinations, want at least 1000", product)
	}
}

func TestDefaultConfigIsValid(t *testing.T) {
	if err := Validate(Default()); err != nil {
		t.Errorf("Validate(Default()) = %v, want nil", err)
	}
}

func TestRandomConfigIsValid(t *testing.T) {
	seen := make(map[Config]bool)
	for range 200 {
		cfg, err := Random()
		if err != nil {
			t.Fatalf("Random() returned error: %v", err)
		}
		if err := Validate(cfg); err != nil {
			t.Fatalf("Random() produced an invalid config: %v (%+v)", err, cfg)
		}
		seen[cfg] = true
	}
	// 200 random draws over ~97k combinations must produce variety.
	if len(seen) < 50 {
		t.Errorf("Random() produced only %d distinct configs in 200 draws; distribution looks broken", len(seen))
	}
}

func TestValidateRejectsUnknownParts(t *testing.T) {
	base := Default()
	mutations := map[string]func(*Config){
		"background": func(c *Config) { c.Background = "kryptonite" },
		"head":       func(c *Config) { c.Head = "triangle" },
		"eyes":       func(c *Config) { c.Eyes = "laser" },
		"mouth":      func(c *Config) { c.Mouth = "" },
		"headgear":   func(c *Config) { c.Headgear = "horns" },
		"accent":     func(c *Config) { c.Accent = "invisible" },
		"skin":       func(c *Config) { c.Skin = "ultraviolet" },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			cfg := base
			mutate(&cfg)
			if err := Validate(cfg); !errors.Is(err, ErrInvalidConfig) {
				t.Errorf("Validate(mutated %s) = %v, want ErrInvalidConfig", name, err)
			}
		})
	}
}

func TestParseJSONStrict(t *testing.T) {
	valid := `{"background":"aurora","head":"circle","eyes":"happy","mouth":"smile","headgear":"none","accent":"teal"}`
	cfg, err := ParseJSON([]byte(valid))
	if err != nil {
		t.Fatalf("ParseJSON(valid) returned error: %v", err)
	}
	if cfg != Default() {
		t.Errorf("ParseJSON(valid) = %+v, want the default config", cfg)
	}

	// A legacy stored config without the skin key defaults to the catalog
	// default tone.
	if cfg.Skin != Default().Skin {
		t.Errorf("legacy ParseJSON skin = %q, want default %q", cfg.Skin, Default().Skin)
	}
	full := `{"background":"aurora","head":"circle","eyes":"happy","mouth":"smile","headgear":"none","accent":"teal","skin":"espresso"}`
	fullCfg, err := ParseJSON([]byte(full))
	if err != nil {
		t.Fatalf("ParseJSON(full) returned error: %v", err)
	}
	if fullCfg.Skin != "espresso" {
		t.Errorf("ParseJSON(full).Skin = %q, want espresso", fullCfg.Skin)
	}

	for name, data := range map[string]string{
		"unknown field":    `{"background":"aurora","head":"circle","eyes":"happy","mouth":"smile","headgear":"none","accent":"teal","evil":true}`,
		"unknown value":    `{"background":"kryptonite","head":"circle","eyes":"happy","mouth":"smile","headgear":"none","accent":"teal"}`,
		"unknown skin":     `{"background":"aurora","head":"circle","eyes":"happy","mouth":"smile","headgear":"none","accent":"teal","skin":"ultraviolet"}`,
		"empty skin":       `{"background":"aurora","head":"circle","eyes":"happy","mouth":"smile","headgear":"none","accent":"teal","skin":""}`,
		"missing field":    `{"background":"aurora","head":"circle","eyes":"happy","mouth":"smile","headgear":"none"}`,
		"empty value":      `{"background":"","head":"circle","eyes":"happy","mouth":"smile","headgear":"none","accent":"teal"}`,
		"malformed JSON":   `{"background":`,
		"not an object":    `["aurora"]`,
		"trailing content": valid + `{}`,
		"numeric value":    `{"background":42,"head":"circle","eyes":"happy","mouth":"smile","headgear":"none","accent":"teal"}`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseJSON([]byte(data)); !errors.Is(err, ErrInvalidConfig) {
				t.Errorf("ParseJSON(%s) = %v, want ErrInvalidConfig", name, err)
			}
		})
	}
}

func TestParseJSONDoesNotEchoInput(t *testing.T) {
	// Client input must never be reflected in error messages (they can end
	// up in logs and API responses).
	injection := `{"background":"<script>alert(1)</script>","head":"circle","eyes":"happy","mouth":"smile","headgear":"none","accent":"teal"}`
	_, err := ParseJSON([]byte(injection))
	if err == nil {
		t.Fatal("ParseJSON(injection) = nil, want error")
	}
	if strings.Contains(err.Error(), "script") || strings.Contains(err.Error(), "alert") {
		t.Errorf("ParseJSON() error echoes client input: %v", err)
	}
}

func TestMarshalJSONStringRoundTrip(t *testing.T) {
	cfg := Config{
		Background: "ocean",
		Head:       "shield",
		Eyes:       "wink",
		Mouth:      "cat",
		Headgear:   "crown",
		Accent:     "amber",
		Skin:       "bronze",
	}
	encoded, err := MarshalJSONString(cfg)
	if err != nil {
		t.Fatalf("MarshalJSONString() returned error: %v", err)
	}
	decoded, err := ParseJSON([]byte(encoded))
	if err != nil {
		t.Fatalf("ParseJSON(MarshalJSONString()) returned error: %v", err)
	}
	if decoded != cfg {
		t.Errorf("round-trip = %+v, want %+v", decoded, cfg)
	}
	// The stored JSON must use exactly the catalog field names.
	var raw map[string]string
	if err := json.Unmarshal([]byte(encoded), &raw); err != nil {
		t.Fatalf("unmarshal encoded config: %v", err)
	}
	for _, key := range Categories {
		if _, ok := raw[key]; !ok {
			t.Errorf("encoded config is missing the %q key", key)
		}
	}
}

func TestMarshalJSONStringNormalizesLegacySkin(t *testing.T) {
	cfg := Default()
	cfg.Skin = ""
	encoded, err := MarshalJSONString(cfg)
	if err != nil {
		t.Fatalf("MarshalJSONString() returned error: %v", err)
	}
	decoded, err := ParseJSON([]byte(encoded))
	if err != nil {
		t.Fatalf("ParseJSON(MarshalJSONString(legacy)) returned error: %v", err)
	}
	if decoded.Skin != Default().Skin {
		t.Errorf("normalized skin = %q, want %q", decoded.Skin, Default().Skin)
	}
}

func TestFromQuery(t *testing.T) {
	values := url.Values{
		"background": {"meadow"},
		"head":       {"hex"},
		"eyes":       {"spark"},
		"mouth":      {"grin"},
		"headgear":   {"beanie"},
		"accent":     {"rose"},
		"skin":       {"cocoa"},
	}
	cfg, err := FromQuery(values)
	if err != nil {
		t.Fatalf("FromQuery(valid) returned error: %v", err)
	}
	if cfg.Background != "meadow" || cfg.Accent != "rose" || cfg.Skin != "cocoa" {
		t.Errorf("FromQuery() = %+v", cfg)
	}

	// Legacy preview URLs without skin are accepted with the default tone.
	delete(values, "skin")
	legacy, err := FromQuery(values)
	if err != nil {
		t.Fatalf("FromQuery(legacy) returned error: %v", err)
	}
	if legacy.Skin != Default().Skin {
		t.Errorf("FromQuery(legacy).Skin = %q, want %q", legacy.Skin, Default().Skin)
	}

	// Missing required parameters are rejected.
	delete(values, "accent")
	if _, err := FromQuery(values); !errors.Is(err, ErrInvalidConfig) {
		t.Errorf("FromQuery(missing accent) = %v, want ErrInvalidConfig", err)
	}
	// Invalid values are rejected.
	values.Set("accent", "not-a-color")
	if _, err := FromQuery(values); !errors.Is(err, ErrInvalidConfig) {
		t.Errorf("FromQuery(invalid accent) = %v, want ErrInvalidConfig", err)
	}
	values.Set("accent", "rose")
	values.Set("skin", "")
	if _, err := FromQuery(values); !errors.Is(err, ErrInvalidConfig) {
		t.Errorf("FromQuery(empty skin) = %v, want ErrInvalidConfig", err)
	}
}

func TestRenderDeterministic(t *testing.T) {
	cfg := Config{
		Background: "nebula",
		Head:       "hex",
		Eyes:       "wink",
		Mouth:      "cat",
		Headgear:   "headphones",
		Accent:     "violet",
	}
	first, err := Render(cfg)
	if err != nil {
		t.Fatalf("Render() returned error: %v", err)
	}
	for range 10 {
		again, err := Render(cfg)
		if err != nil {
			t.Fatalf("Render() returned error: %v", err)
		}
		if string(again) != string(first) {
			t.Fatal("Render() is not deterministic for identical configs")
		}
	}
}

func TestRenderProducesWellFormedSVG(t *testing.T) {
	catalog := Catalog()
	// Render every part of every category at least once and validate the
	// XML structure.
	for _, category := range catalog {
		for _, part := range category.Parts {
			cfg := Default()
			switch category.Key {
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
			svg, err := Render(cfg)
			if err != nil {
				t.Fatalf("Render(%s=%s) returned error: %v", category.Key, part.ID, err)
			}
			if err := assertWellFormedSVG(svg); err != nil {
				t.Fatalf("Render(%s=%s) produced malformed SVG: %v\n%s", category.Key, part.ID, err, svg)
			}
		}
	}
}

func TestRenderFullCatalogSample(t *testing.T) {
	// Walk a deterministic cross-section of the full combination space
	// (every background × every accent × a fixed face) and verify the
	// renderer never fails and always emits distinct output per config.
	seen := make(map[string]bool)
	catalog := Catalog()
	for _, bg := range catalog[0].Parts {
		for _, accent := range catalog[5].Parts {
			cfg := Config{
				Background: bg.ID,
				Head:       "circle",
				Eyes:       "happy",
				Mouth:      "smile",
				Headgear:   "cap",
				Accent:     accent.ID,
			}
			svg, err := Render(cfg)
			if err != nil {
				t.Fatalf("Render(%+v) returned error: %v", cfg, err)
			}
			key := string(svg)
			if seen[key] {
				t.Errorf("configs %s and another produced identical SVGs", cfg)
			}
			seen[key] = true
		}
	}
	if len(seen) != 64 {
		t.Errorf("rendered %d distinct SVGs, want 64 (8 backgrounds × 8 accents)", len(seen))
	}
}

func TestRenderUsesSkinToneForHead(t *testing.T) {
	light := Default()
	light.Skin = "porcelain"
	dark := Default()
	dark.Skin = "espresso"
	lightSVG, err := Render(light)
	if err != nil {
		t.Fatalf("Render(light) returned error: %v", err)
	}
	darkSVG, err := Render(dark)
	if err != nil {
		t.Fatalf("Render(dark) returned error: %v", err)
	}
	if !strings.Contains(string(lightSVG), skinColors["porcelain"]) {
		t.Errorf("light render is missing the porcelain head fill")
	}
	if !strings.Contains(string(darkSVG), skinColors["espresso"]) {
		t.Errorf("dark render is missing the espresso head fill")
	}
	if string(lightSVG) == string(darkSVG) {
		t.Errorf("distinct skin tones produced identical SVGs")
	}
	// Legacy configs without a skin field render with the default tone.
	legacy := Default()
	legacy.Skin = ""
	legacySVG, err := Render(legacy)
	if err != nil {
		t.Fatalf("Render(legacy) returned error: %v", err)
	}
	if !strings.Contains(string(legacySVG), skinColors[Default().Skin]) {
		t.Errorf("legacy render is missing the default skin fill")
	}
}

func TestRenderRejectsInvalidConfig(t *testing.T) {
	cfg := Default()
	cfg.Headgear = "horns-of-doom"
	if _, err := Render(cfg); !errors.Is(err, ErrInvalidConfig) {
		t.Errorf("Render(invalid) = %v, want ErrInvalidConfig", err)
	}
}

func TestRenderContainsNoCallerControlledData(t *testing.T) {
	// Every rendered byte comes from catalog constants: the output for a
	// valid config never contains angle brackets beyond the SVG markup
	// itself, and hostile strings cannot enter because validation rejects
	// them first.
	cfg := Config{
		Background: "ember",
		Head:       "pill",
		Eyes:       "wide",
		Mouth:      "open",
		Headgear:   "antenna",
		Accent:     "sky",
		Skin:       "honey",
	}
	svg, err := Render(cfg)
	if err != nil {
		t.Fatalf("Render() returned error: %v", err)
	}
	text := string(svg)
	if !strings.HasPrefix(text, "<svg") || !strings.HasSuffix(text, "</svg>") {
		t.Errorf("Render() output is not a bare SVG document: %.80q", text)
	}
	if strings.Contains(text, "<?") || strings.Contains(text, "<!") {
		t.Errorf("Render() output contains processing instructions or declarations")
	}
	// The accent color and background base must appear (palette wiring).
	if !strings.Contains(text, "#38BDF8") { // sky accent
		t.Errorf("Render() output is missing the accent color")
	}
	if !strings.Contains(text, "#C2410C") { // ember background
		t.Errorf("Render() output is missing the background color")
	}
}
