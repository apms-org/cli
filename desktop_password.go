package main

import (
	"crypto/rand"
	"encoding/json"
	"math/big"
	"strings"

	src "github.com/aaravmaloo/apm/src"
)

// Password generation and strength for the native phone apps, so they share
// pm's rules instead of carrying their own. The character sets, word list
// and options match the desktop generator's.
var genSets = []string{
	"ABCDEFGHIJKLMNOPQRSTUVWXYZ",
	"abcdefghijklmnopqrstuvwxyz",
	"0123456789",
	"!@#$%^&*()-_=+[]{};:,.?/~",
}

func randIndex(n int) (int, error) {
	i, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		return 0, err
	}
	return int(i.Int64()), nil
}

// genOptions are the desktop generator's settings. Unset booleans default
// to on, as there.
type genOptions struct {
	Mode           string  `json:"mode"`
	Length         int     `json:"length"`
	Upper          *bool   `json:"upper"`
	Lower          *bool   `json:"lower"`
	Digits         *bool   `json:"digits"`
	Symbols        *bool   `json:"symbols"`
	AvoidAmbiguous bool    `json:"avoidAmbiguous"`
	Words          int     `json:"words"`
	Separator      *string `json:"separator"`
	Capitalize     *bool   `json:"capitalize"`
	Number         *bool   `json:"number"`
}

const genAmbiguous = "Il1O0o|`'\""

func on(b *bool) bool { return b == nil || *b }

// generatePassword draws one character from every chosen set, fills the rest
// from all of them, then shuffles, as the desktop generator does.
func generatePassword(o genOptions) (string, error) {
	var pools []string
	for i, use := range []*bool{o.Upper, o.Lower, o.Digits, o.Symbols} {
		if !on(use) {
			continue
		}
		set := genSets[i]
		if o.AvoidAmbiguous {
			set = strings.Map(func(r rune) rune {
				if strings.ContainsRune(genAmbiguous, r) {
					return -1
				}
				return r
			}, set)
		}
		pools = append(pools, set)
	}
	if len(pools) == 0 {
		pools = []string{genSets[1]}
	}
	all := strings.Join(pools, "")
	out := make([]byte, 0, o.Length)
	for _, set := range pools {
		i, err := randIndex(len(set))
		if err != nil {
			return "", err
		}
		out = append(out, set[i])
	}
	for len(out) < o.Length {
		i, err := randIndex(len(all))
		if err != nil {
			return "", err
		}
		out = append(out, all[i])
	}
	for i := len(out) - 1; i > 0; i-- {
		j, err := randIndex(i + 1)
		if err != nil {
			return "", err
		}
		out[i], out[j] = out[j], out[i]
	}
	return string(out[:o.Length]), nil
}

// generatePassphrase picks words from genWords, capitalised and with one
// digit appended to a random word when asked.
func generatePassphrase(o genOptions) (string, error) {
	words := make([]string, o.Words)
	for i := range words {
		j, err := randIndex(len(genWords))
		if err != nil {
			return "", err
		}
		w := genWords[j]
		if on(o.Capitalize) {
			w = strings.ToUpper(w[:1]) + w[1:]
		}
		words[i] = w
	}
	if on(o.Number) {
		i, err := randIndex(len(words))
		if err != nil {
			return "", err
		}
		d, err := randIndex(10)
		if err != nil {
			return "", err
		}
		words[i] += string(rune('0' + d))
	}
	sep := "-"
	if o.Separator != nil {
		sep = *o.Separator
	}
	return strings.Join(words, sep), nil
}

func generatePIN(n int) (string, error) {
	out := make([]byte, n)
	for i := range out {
		d, err := randIndex(10)
		if err != nil {
			return "", err
		}
		out[i] = byte('0' + d)
	}
	return string(out), nil
}

// strengthScore buckets bits the way the desktop meter does: 0 very weak to 4 strong.
func strengthScore(bits float64) int {
	switch {
	case bits < 28:
		return 0
	case bits < 40:
		return 1
	case bits < 60:
		return 2
	case bits < 80:
		return 3
	}
	return 4
}

func strengthView(pw string, inputs []string) map[string]any {
	r := src.PasswordStrength(pw, inputs...)
	score := strengthScore(r.Bits)
	if r.Weak() && score > 1 {
		score = 1
	}
	return map[string]any{"bits": int(r.Bits), "score": score, "weak": r.Weak()}
}

// hPasswordGenerate makes a random password, passphrase or PIN with the
// desktop generator's options, and rates it.
func hPasswordGenerate(s *desktopServer, p json.RawMessage) (any, error) {
	var in genOptions
	if err := decodeParams(p, &in); err != nil {
		return nil, err
	}
	var pw string
	var err error
	switch in.Mode {
	case "passphrase":
		if in.Words == 0 {
			in.Words = 5
		}
		if in.Words < 3 || in.Words > 12 {
			return nil, rpcErr("invalid", "Choose from 3 to 12 words.")
		}
		pw, err = generatePassphrase(in)
	case "pin":
		if in.Length == 0 {
			in.Length = 6
		}
		if in.Length < 4 || in.Length > 12 {
			return nil, rpcErr("invalid", "Choose a PIN of 4 to 12 digits.")
		}
		pw, err = generatePIN(in.Length)
	default:
		if in.Length == 0 {
			in.Length = 20
		}
		if in.Length < 8 || in.Length > 128 {
			return nil, rpcErr("invalid", "Choose a length from 8 to 128.")
		}
		pw, err = generatePassword(in)
	}
	if err != nil {
		return nil, err
	}
	out := strengthView(pw, nil)
	out["password"] = pw
	return out, nil
}

func hPasswordStrength(s *desktopServer, p json.RawMessage) (any, error) {
	var in struct {
		Password string   `json:"password"`
		Inputs   []string `json:"inputs"`
	}
	if err := decodeParams(p, &in); err != nil {
		return nil, err
	}
	return strengthView(in.Password, in.Inputs), nil
}
