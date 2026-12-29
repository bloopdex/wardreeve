package authn

import "testing"

// Hashes come from imports. A crafted one must not cost more than the limits say.
func FuzzHash(f *testing.F) {
	for _, s := range []string{"$argon2id$v=19$m=32768,t=3,p=1$c2FsdHNhbHQ$a2V5a2V5a2V5a2V5a2V5aw", "$argon2id$v=19$m=4294967295,t=1,p=1$c2FsdHNhbHQ$a2V5a2V5a2V5a2V5a2V5aw", "$2b$10$", "$$$$$", "$argon2id$v=19$m=-1,t=0,p=0$$"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		m, n, p, salt, key, err := parseHash(s)
		if err == nil && (m > 1<<20 || n > 20 || p > 16 || p == 0 || n == 0 || len(salt) < 8 || len(key) < 16) {
			t.Errorf("%q: %d %d %d", s, m, n, p)
		}
		CheckHash(s)
	})
}
