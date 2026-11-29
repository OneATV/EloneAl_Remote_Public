package deviceid

import "testing"

func TestGenerateProducesCanonicalID(t *testing.T) {
	for i := 0; i < 32; i++ {
		id, err := Generate()
		if err != nil {
			t.Fatalf("Generate: %v", err)
		}
		if !Valid(id) {
			t.Fatalf("Generate returned invalid ID %q", id)
		}
	}
}

func TestValid(t *testing.T) {
	for _, id := range []string{"100000000", "847291563", "999999999"} {
		if !Valid(id) {
			t.Errorf("expected valid ID %q", id)
		}
	}
	for _, id := range []string{"", "012345678", "12345678", "1234567890", "123 456 789", "12345678x", "１２３４５６７８９"} {
		if Valid(id) {
			t.Errorf("expected invalid ID %q", id)
		}
	}
}
