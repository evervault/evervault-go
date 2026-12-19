package evervault

import (
	"os"
	"strconv"
	"time"
)

// Curve is an elliptic curve that the client can encrypt with.
type Curve string

const (
	// CurveP256 is NIST P-256 (prime256v1, secp256r1).
	CurveP256 Curve = "P-256"
	// CurveP384 is NIST P-384 (secp384r1).
	CurveP384 Curve = "P-384"
	// DefaultCurve is the curve that the client encrypts with when Config.Curve is empty.
	DefaultCurve = CurveP384
)

// Config holds the configuration for the Evervault Client.
type Config struct {
	EvervaultCaURL             string        // URL for the Evervault CA.
	EvervaultCagesCaURL        string        // URL for the Evervault Cages CA.
	RelayURL                   string        // URL for the Evervault Relay.
	EvAPIURL                   string        // URL for the Evervault API.
	CagesPollingInterval       time.Duration // Polling interval for obtaining fresh attestation doc in seconds
	AttestationPollingInterval time.Duration // Polling interval for obtaining fresh attestation doc in seconds
	Curve                      Curve         // Curve to encrypt with. If it is empty, the client uses DefaultCurve.
}

// MakeConfig loads the Evervault client configuration from environment variables.
// It falls back to default values if the environment variables are not set.
func MakeConfig() Config {
	return Config{
		EvervaultCaURL:             getEnvOrDefault("EV_CA_URL", "https://ca.evervault.com"),
		EvervaultCagesCaURL:        getEnvOrDefault("EV_CAGES_CA_URL", "https://cages-ca.evervault.com/cages-ca.crt"),
		RelayURL:                   getEnvOrDefault("EV_RELAY_URL", "https://relay.evervault.com"),
		EvAPIURL:                   getEnvOrDefault("EV_API_URL", "https://api.evervault.com"),
		CagesPollingInterval:       getAttestationPollingInterval(),
		AttestationPollingInterval: getAttestationPollingInterval(),
		Curve:                      DefaultCurve,
	}
}

func getAttestationPollingInterval() time.Duration {
	const defaultPollingInterval = 120

	intervalStr := os.Getenv("EV_ATTESTATION_POLLING_INTERVAL")

	if intervalStr == "" {
		intervalStr = getEnvOrDefault("EV_CAGES_POLLING_INTERVAL", "120")
	}

	interval, err := strconv.ParseInt(intervalStr, 10, 64)
	if err != nil {
		return defaultPollingInterval
	}

	return time.Duration(interval) * time.Second
}

// getEnvOrDefault retrieves the value of an environment variable or returns a default value if not set.
func getEnvOrDefault(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}

	return defaultValue
}
