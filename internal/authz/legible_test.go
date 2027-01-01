package authz

import "testing"

// The one who asks for an approval chooses the values, and the approvers decide by what they read.
func TestValuesAreLegible(t *testing.T) {
	for want, d := range map[string]Details{
		`amount=12500000, to=Bea Müller, context.channel=web`: {Attributes: map[string]any{"amount": 12500000.0, "to": "Bea Müller"}, Context: map[string]any{"channel": "web"}},
		`amount=5000, note="x, amount=5"`:                     {Attributes: map[string]any{"amount": "5000", "note": "x, amount=5"}},
		`note="\u202e5"`:                                      {Attributes: map[string]any{"note": string(rune(0x202e)) + "5"}},
		`note="a\nb"`:                                         {Attributes: map[string]any{"note": "a\nb"}},
		`tags=["a, b", c]`:                                    {Attributes: map[string]any{"tags": []any{"a, b", "c"}}},
	} {
		if got := d.String(); got != want {
			t.Errorf("%s, want %s", got, want)
		}
	}
}
