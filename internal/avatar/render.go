package avatar

import (
	"fmt"
	"strings"
)

// Palette constants. Every color emitted by the renderer is one of these
// fixed literals; no runtime value ever reaches the markup.
const (
	inkColor     = "#1F2937" // eyes, mouths, outlines
	headStroke   = "#0F172A" // head outline (drawn at low opacity)
	blushOpacity = "0.45"
	patternID    = "p" // per-document pattern ID (SVGs are standalone)
)

// accentColors maps accent part IDs to their fill color.
var accentColors = map[string]string{
	"teal":   "#14B8A6",
	"coral":  "#F97316",
	"amber":  "#FACC15",
	"violet": "#8B5CF6",
	"sky":    "#38BDF8",
	"lime":   "#A3E635",
	"rose":   "#FB7185",
	"slate":  "#94A3B8",
}

// skinColors maps skin tone part IDs to their fixed head fill color. The
// palette spans eight diverse neutral tones so every avatar reads clearly
// on every background.
var skinColors = map[string]string{
	"porcelain": "#F7DDC9",
	"sand":      "#EBC3A3",
	"honey":     "#DFA879",
	"bronze":    "#C98F5E",
	"umber":     "#AD6F44",
	"chestnut":  "#8A5634",
	"cocoa":     "#68402A",
	"espresso":  "#4A2C1E",
}

// backgroundLayers maps background part IDs to the full-bleed layers drawn
// beneath the head: a base color plus an optional pattern overlay.
type backgroundLayer struct {
	base    string
	pattern string // empty = solid background
}

var backgrounds = map[string]backgroundLayer{
	"midnight": {base: "#1E2A4A"},
	"dusk":     {base: "#5B4A8A"},
	"aurora":   {base: "#0F766E", pattern: dotsPattern("#14B8A6", "8", "1.2")},
	"ember":    {base: "#C2410C", pattern: stripesPattern("#FB923C")},
	"meadow":   {base: "#4D7C0F", pattern: dotsPattern("#A3E635", "8", "1.2")},
	"ocean":    {base: "#1D4ED8", pattern: ringsPattern("#60A5FA")},
	"paper":    {base: "#E7E5E4"},
	"nebula":   {base: "#6D28D9", pattern: ringsPattern("#C4B5FD")},
}

// dotsPattern builds an SVG <pattern> of small dots.
func dotsPattern(color string, size string, r string) string {
	return `<pattern id="` + patternID + `" width="` + size + `" height="` + size +
		`" patternUnits="userSpaceOnUse"><circle cx="2" cy="2" r="` + r +
		`" fill="` + color + `" opacity="0.35"/></pattern>`
}

// stripesPattern builds an SVG <pattern> of diagonal stripes.
func stripesPattern(color string) string {
	return `<pattern id="` + patternID + `" width="8" height="8" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">` +
		`<rect width="3" height="8" fill="` + color + `" opacity="0.3"/></pattern>`
}

// ringsPattern builds an SVG <pattern> of concentric ring outlines.
func ringsPattern(color string) string {
	return `<pattern id="` + patternID + `" width="12" height="12" patternUnits="userSpaceOnUse">` +
		`<circle cx="6" cy="6" r="4" fill="none" stroke="` + color + `" stroke-width="1" opacity="0.3"/></pattern>`
}

// headShapes maps head part IDs to the base shape path/element markup.
// The head uses a fixed warm-white fill with a subtle dark outline so it
// reads cleanly on every background.
var headShapes = map[string]string{
	"circle":  `<circle cx="32" cy="36" r="19"/>`,
	"rounded": `<rect x="13" y="17" width="38" height="38" rx="12"/>`,
	"shield":  `<path d="M32 15 L50 22 V35 C50 45.5 42.5 52.5 32 56 C21.5 52.5 14 45.5 14 35 V22 Z"/>`,
	"hex":     `<path d="M32 16 L49.3 26 L49.3 46 L32 56 L14.7 46 L14.7 26 Z"/>`,
	"square":  `<rect x="14" y="18" width="36" height="36" rx="6"/>`,
	"pill":    `<rect x="14" y="20" width="36" height="32" rx="16"/>`,
}

// eyeSets maps eye part IDs to the eye markup drawn at the fixed eye
// positions (left 25,34 and right 39,34).
var eyeSets = map[string]string{
	"dots": `<circle cx="25" cy="34" r="2.6" fill="COLOR"/><circle cx="39" cy="34" r="2.6" fill="COLOR"/>`,
	"happy": `<path d="M21.5 35 Q25 31 28.5 35" stroke="COLOR" stroke-width="2.2" fill="none" stroke-linecap="round"/>` +
		`<path d="M35.5 35 Q39 31 42.5 35" stroke="COLOR" stroke-width="2.2" fill="none" stroke-linecap="round"/>`,
	"wink": `<path d="M21.5 35 Q25 31 28.5 35" stroke="COLOR" stroke-width="2.2" fill="none" stroke-linecap="round"/>` +
		`<circle cx="39" cy="34" r="2.6" fill="COLOR"/>`,
	"sleepy": `<path d="M21.5 33 Q25 36.5 28.5 33" stroke="COLOR" stroke-width="2.2" fill="none" stroke-linecap="round"/>` +
		`<path d="M35.5 33 Q39 36.5 42.5 33" stroke="COLOR" stroke-width="2.2" fill="none" stroke-linecap="round"/>`,
	"spark": `<circle cx="25" cy="34" r="2.6" fill="COLOR"/><circle cx="39" cy="34" r="2.6" fill="COLOR"/>` +
		`<circle cx="26" cy="33" r="0.9" fill="#FFFFFF"/><circle cx="40" cy="33" r="0.9" fill="#FFFFFF"/>`,
	"wide": `<circle cx="25" cy="34" r="3.8" fill="COLOR"/><circle cx="39" cy="34" r="3.8" fill="COLOR"/>` +
		`<circle cx="26.2" cy="32.8" r="1.2" fill="#FFFFFF"/><circle cx="40.2" cy="32.8" r="1.2" fill="#FFFFFF"/>`,
}

// mouths maps mouth part IDs to the mouth markup centered at (32, 43).
var mouths = map[string]string{
	"smile":   `<path d="M26 42 Q32 47.5 38 42" stroke="COLOR" stroke-width="2.2" fill="none" stroke-linecap="round"/>`,
	"grin":    `<path d="M25.5 42 Q32 49.5 38.5 42 Z" fill="COLOR"/>`,
	"neutral": `<path d="M27.5 43.5 H36.5" stroke="COLOR" stroke-width="2.2" fill="none" stroke-linecap="round"/>`,
	"open":    `<ellipse cx="32" cy="43.5" rx="3.4" ry="4.2" fill="COLOR"/>`,
	"cat":     `<path d="M26 42.5 Q29 45.5 32 42.5 Q35 45.5 38 42.5" stroke="COLOR" stroke-width="2" fill="none" stroke-linecap="round"/>`,
	"smirk":   `<path d="M27 43 Q33 46.5 37.5 41.5" stroke="COLOR" stroke-width="2.2" fill="none" stroke-linecap="round"/>`,
}

// headgear maps headgear part IDs to the accessory markup drawn above the
// head in the accent color. The "none" part is absent from the map.
var headgear = map[string]string{
	"cap": `<path d="M19 21 Q32 7 45 21 Z" fill="ACCENT" stroke="COLOR" stroke-width="1.5"/>` +
		`<ellipse cx="47" cy="22" rx="7" ry="2.5" fill="ACCENT" stroke="COLOR" stroke-width="1.5"/>` +
		`<circle cx="32" cy="9.5" r="1.8" fill="ACCENT" stroke="COLOR" stroke-width="1.2"/>`,
	"crown": `<path d="M20 21 L20 12 L26 16.5 L32 9 L38 16.5 L44 12 L44 21 Z" fill="ACCENT" stroke="COLOR" stroke-width="1.5"/>` +
		`<circle cx="32" cy="17.5" r="1.5" fill="COLOR"/>`,
	"headphones": `<path d="M18 30 Q18 12 32 12 Q46 12 46 30" stroke="ACCENT" stroke-width="3" fill="none"/>` +
		`<rect x="15" y="28" width="6" height="10" rx="2.5" fill="ACCENT" stroke="COLOR" stroke-width="1.5"/>` +
		`<rect x="43" y="28" width="6" height="10" rx="2.5" fill="ACCENT" stroke="COLOR" stroke-width="1.5"/>`,
	"antenna": `<path d="M32 15 V7" stroke="COLOR" stroke-width="2" stroke-linecap="round"/>` +
		`<circle cx="32" cy="6" r="2.8" fill="ACCENT" stroke="COLOR" stroke-width="1.5"/>`,
	"bandana": `<path d="M16.5 25 Q32 13 47.5 25 L47.5 21 Q32 9.5 16.5 21 Z" fill="ACCENT" stroke="COLOR" stroke-width="1.5"/>` +
		`<path d="M46 22 L52.5 26.5 L45 27 Z" fill="ACCENT" stroke="COLOR" stroke-width="1.2"/>`,
	"beanie": `<path d="M18 22 Q18 9 32 9 Q46 9 46 22 Z" fill="ACCENT" stroke="COLOR" stroke-width="1.5"/>` +
		`<rect x="16.5" y="20" width="31" height="5.5" rx="2.75" fill="ACCENT" stroke="COLOR" stroke-width="1.5"/>` +
		`<circle cx="32" cy="7.5" r="3" fill="COLOR" fill-opacity="0.15" stroke="COLOR" stroke-width="1.2"/>`,
}

// Render draws the avatar for a validated configuration as a standalone
// SVG document. The configuration is validated first; because every layer
// is a fixed catalog constant, the output contains no caller-controlled
// data and is byte-identical for identical configurations.
func Render(cfg Config) ([]byte, error) {
	if err := Validate(cfg); err != nil {
		return nil, err
	}
	accent, err := accentColor(cfg.Accent)
	if err != nil {
		return nil, err
	}
	skinID := cfg.Skin
	if skinID == "" {
		skinID = Default().Skin
	}
	skin, err := skinColor(skinID)
	if err != nil {
		return nil, err
	}
	bg := backgrounds[cfg.Background]

	var b strings.Builder
	b.WriteString(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" width="64" height="64" role="img" aria-hidden="true">`)
	if bg.pattern != "" {
		b.WriteString(`<defs>`)
		b.WriteString(bg.pattern)
		b.WriteString(`</defs>`)
	}
	b.WriteString(`<rect width="64" height="64" fill="`)
	b.WriteString(bg.base)
	b.WriteString(`"/>`)
	if bg.pattern != "" {
		b.WriteString(`<rect width="64" height="64" fill="url(#`)
		b.WriteString(patternID)
		b.WriteString(`)"/>`)
	}
	// Head base.
	b.WriteString(`<g fill="`)
	b.WriteString(skin)
	b.WriteString(`" stroke="`)
	b.WriteString(headStroke)
	b.WriteString(`" stroke-opacity="0.25" stroke-width="1.5">`)
	b.WriteString(headShapes[cfg.Head])
	b.WriteString(`</g>`)
	// Accent blush.
	b.WriteString(`<circle cx="21.5" cy="40" r="2.4" fill="`)
	b.WriteString(accent)
	b.WriteString(`" opacity="`)
	b.WriteString(blushOpacity)
	b.WriteString(`"/><circle cx="42.5" cy="40" r="2.4" fill="`)
	b.WriteString(accent)
	b.WriteString(`" opacity="`)
	b.WriteString(blushOpacity)
	b.WriteString(`"/>`)
	// Eyes and mouth (ink).
	b.WriteString(substitute(eyeSets[cfg.Eyes], "COLOR", inkColor))
	b.WriteString(substitute(mouths[cfg.Mouth], "COLOR", inkColor))
	// Headgear (accent) or nothing.
	if gear, ok := headgear[cfg.Headgear]; ok {
		b.WriteString(substitute(substitute(gear, "ACCENT", accent), "COLOR", inkColor))
	}
	b.WriteString(`</svg>`)
	return []byte(b.String()), nil
}

// accentColor resolves an accent part ID to its fixed palette color.
func accentColor(id string) (string, error) {
	color, ok := accentColors[id]
	if !ok {
		return "", fmt.Errorf("avatar: unknown accent part %q", id)
	}
	return color, nil
}

// skinColor resolves a skin tone part ID to its fixed palette color.
func skinColor(id string) (string, error) {
	color, ok := skinColors[id]
	if !ok {
		return "", fmt.Errorf("avatar: unknown skin part %q", id)
	}
	return color, nil
}

// substitute replaces every placeholder in a part template. Part templates
// are server constants; the replacement values are palette literals.
func substitute(template, placeholder, value string) string {
	return strings.ReplaceAll(template, placeholder, value)
}
