package main

import (
	"strings"
	"testing"
)

func TestGeneratePasswordUsesEverySet(t *testing.T) {
	for i := 0; i < 200; i++ {
		pw, err := generatePassword(genOptions{Length: 8})
		if err != nil {
			t.Fatal(err)
		}
		if len(pw) != 8 {
			t.Fatalf("length %d", len(pw))
		}
		for _, set := range genSets {
			if !strings.ContainsAny(pw, set) {
				t.Fatalf("%q has nothing from %q", pw, set)
			}
		}
	}
}

func TestStrengthView(t *testing.T) {
	if v := strengthView("password", nil); v["weak"] != true || v["score"].(int) > 1 {
		t.Fatalf("common password: %v", v)
	}
	pw, _ := generatePassword(genOptions{Length: 20})
	if v := strengthView(pw, nil); v["weak"] != false || v["score"].(int) < 3 {
		t.Fatalf("generated password: %v", v)
	}
}

func TestGeneratePassphraseAndPIN(t *testing.T) {
	off := false
	pp, err := generatePassphrase(genOptions{Words: 4, Capitalize: &off, Number: &off})
	if err != nil {
		t.Fatal(err)
	}
	if parts := strings.Split(pp, "-"); len(parts) != 4 || strings.ToLower(pp) != pp {
		t.Fatalf("passphrase %q", pp)
	}
	pin, _ := generatePIN(6)
	if len(pin) != 6 || strings.Trim(pin, "0123456789") != "" {
		t.Fatalf("pin %q", pin)
	}
	noSym, _ := generatePassword(genOptions{Length: 30, Symbols: &off, AvoidAmbiguous: true})
	if strings.ContainsAny(noSym, genSets[3]+genAmbiguous) {
		t.Fatalf("options ignored: %q", noSym)
	}
}
