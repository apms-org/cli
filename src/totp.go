package apm

import (
	"strings"
	"time"

	"github.com/pquerna/otp/totp"
)

// TOTPPeriod is the code lifetime in seconds for every one-time code APM shows.
const TOTPPeriod = 30

func GenerateTOTP(secret string) (string, error) {
	return TOTPAt(secret, time.Now())
}

// TOTPAt is the 6-digit code for a setup key at a moment. Spaces, dashes
// and case in the key are ignored, as the apps accept them.
func TOTPAt(secret string, at time.Time) (string, error) {
	secret = strings.NewReplacer(" ", "", "-", "").Replace(secret)
	return totp.GenerateCode(strings.ToUpper(secret), at)
}

func TimeRemaining() int {
	return 30 - (int(time.Now().Unix()) % 30)
}
