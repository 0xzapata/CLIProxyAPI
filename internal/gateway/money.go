package gateway

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
)

// Pico is an amount of US dollars counted in pico-dollars (1e-12 USD).
//
// All money in the gateway is integer arithmetic so sums never drift and a
// stored amount always reads back exactly. An int64 holds a little over
// nine million dollars, which is far beyond any per-key budget.
type Pico int64

// PicoPerUSD is the number of pico-dollars in one dollar.
const PicoPerUSD Pico = 1_000_000_000_000

// usdDecimals is the precision accepted for dollar amounts and prices.
// A price of USD per million tokens with six decimals maps exactly onto a
// whole number of pico-dollars per token.
const usdDecimals = 6

var errBadDecimal = errors.New("invalid decimal amount")

// parseDecimalScaled parses a non-negative decimal string with at most
// usdDecimals fractional digits and returns it multiplied by 10^usdDecimals.
func parseDecimalScaled(raw string) (int64, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, errBadDecimal
	}
	if strings.HasPrefix(s, "+") {
		s = s[1:]
	}
	if strings.HasPrefix(s, "-") {
		return 0, fmt.Errorf("%w: negative amounts are not allowed", errBadDecimal)
	}
	intPart, fracPart, _ := strings.Cut(s, ".")
	if intPart == "" {
		intPart = "0"
	}
	if len(fracPart) > usdDecimals {
		return 0, fmt.Errorf("%w: at most %d decimal places", errBadDecimal, usdDecimals)
	}
	for _, r := range intPart + fracPart {
		if r < '0' || r > '9' {
			return 0, errBadDecimal
		}
	}
	fracPart += strings.Repeat("0", usdDecimals-len(fracPart))
	whole, err := strconv.ParseInt(intPart, 10, 64)
	if err != nil {
		return 0, errBadDecimal
	}
	frac, err := strconv.ParseInt(fracPart, 10, 64)
	if err != nil {
		return 0, errBadDecimal
	}
	const scale = 1_000_000
	if whole > (math.MaxInt64-frac)/scale {
		return 0, fmt.Errorf("%w: amount too large", errBadDecimal)
	}
	return whole*scale + frac, nil
}

// ParseUSD parses a dollar amount such as "12.50" into pico-dollars.
func ParseUSD(raw string) (Pico, error) {
	micro, err := parseDecimalScaled(raw)
	if err != nil {
		return 0, err
	}
	// micro-dollars -> pico-dollars
	if micro > math.MaxInt64/1_000_000 {
		return 0, fmt.Errorf("%w: amount too large", errBadDecimal)
	}
	return Pico(micro * 1_000_000), nil
}

// ParsePricePerMillion parses "USD per million tokens" and returns the
// price of a single token in pico-dollars. Since 1 USD/M = 1e-6 USD/token =
// 1e6 pico/token, the scaled six-decimal value is exactly pico per token.
func ParsePricePerMillion(raw string) (Pico, error) {
	v, err := parseDecimalScaled(raw)
	if err != nil {
		return 0, err
	}
	return Pico(v), nil
}

// USDString formats pico-dollars as a dollar amount with up to six decimals.
func (p Pico) USDString() string {
	neg := p < 0
	v := int64(p)
	if neg {
		v = -v
	}
	micro := v / 1_000_000 // drop sub-micro precision for display
	whole := micro / 1_000_000
	frac := micro % 1_000_000
	out := strconv.FormatInt(whole, 10)
	if frac != 0 {
		fs := fmt.Sprintf("%06d", frac)
		fs = strings.TrimRight(fs, "0")
		out += "." + fs
	}
	if neg {
		out = "-" + out
	}
	return out
}

// PricePerMillionString formats a per-token pico price as USD per million.
func (p Pico) PricePerMillionString() string {
	v := int64(p)
	whole := v / 1_000_000
	frac := v % 1_000_000
	out := strconv.FormatInt(whole, 10)
	if frac != 0 {
		out += "." + strings.TrimRight(fmt.Sprintf("%06d", frac), "0")
	}
	return out
}

// mulSat multiplies a token count by a per-token price, saturating instead
// of overflowing. Negative token counts are treated as zero.
func mulSat(tokens int64, price Pico) Pico {
	if tokens <= 0 || price <= 0 {
		return 0
	}
	if tokens > math.MaxInt64/int64(price) {
		return Pico(math.MaxInt64)
	}
	return Pico(tokens * int64(price))
}

// addSat adds two non-negative amounts, saturating at MaxInt64.
func addSat(a, b Pico) Pico {
	if b > 0 && a > Pico(math.MaxInt64)-b {
		return Pico(math.MaxInt64)
	}
	return a + b
}

// addSatInt adds two int64 values, saturating at MaxInt64 for positive overflow.
func addSatInt(a, b int64) int64 {
	if b > 0 && a > math.MaxInt64-b {
		return math.MaxInt64
	}
	return a + b
}
