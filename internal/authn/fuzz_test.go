package authn

import "testing"

// Hashes come from imports. A crafted one must not cost more than the limits say.
func FuzzHash(f *testing.F) {
	for _, s := range []string{"$argon2id$v=19$m=32768,t=3,p=1$c2FsdHNhbHQ$a2V5a2V5a2V5a2V5a2V5aw", "$argon2id$v=19$m=4294967295,t=1,p=1$c2FsdHNhbHQ$a2V5a2V5a2V5a2V5a2V5aw", "$2b$10$", "$$$$$", "$scrypt$ln=15,r=8,p=1$c2FsdHNhbHQ$a2V5a2V5a2V5a2V5a2V5aw", "$scrypt$ln=63,r=8,p=1$c2FsdHNhbHQ$a2V5a2V5a2V5a2V5a2V5aw", "$pbkdf2-sha256$i=27500$c2FsdHNhbHQ$a2V5a2V5a2V5a2V5a2V5aw", "$argon2id$v=19$m=-1,t=0,p=0$$"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if k, err := parseHash(s); err == nil && (k.memory > maxHashMemory || k.memory == 0 || k.matches == nil) {
			t.Errorf("%q: %d KiB", s, k.memory)
		}
	})
}
