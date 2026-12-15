package authn

import "testing"

func TestPasswordHashRoundTrip(t *testing.T) {
	hash, err := HashPassword("StrongPass123!")
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}
	if !CheckPassword(hash, "StrongPass123!") {
		t.Fatal("correct password did not match")
	}
	if CheckPassword(hash, "WrongPass123!") {
		t.Fatal("incorrect password matched")
	}
}

func TestPasswordPolicy(t *testing.T) {
	for _, password := range []string{"short", "alllowercase123", "ALLUPPERCASE123", "NoDigitsHere!"} {
		if err := ValidatePassword(password); err == nil {
			t.Errorf("expected password %q to fail validation", password)
		}
	}
}
