package evervault_test

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/evervault/evervault-go"
	"github.com/stretchr/testify/require"
)

// The tests in this file decrypt the client's output without the SDK's crypto code. The KDF input is the ephemeral
// key in a SubjectPublicKeyInfo with explicit curve parameters. The tests build it from the parameters of the
// standard library's crypto/elliptic, not from the SDK's hard-coded DER prefixes.

type testCurve struct {
	name       evervault.Curve
	ecdh       ecdh.Curve
	elliptic   elliptic.Curve
	seed       string // The seed of the curve (ANSI X9.62). crypto/elliptic does not include it.
	version    string
	aadVersion byte
}

var testCurves = []testCurve{
	{evervault.CurveP256, ecdh.P256(), elliptic.P256(), "c49d360886e704936a6678e1139d26b7819f7e90", "QkTC", 1},
	// TODO(P-384): "TODOP384" and 2 are placeholders. Keep them the same as in internal/crypto.
	{evervault.CurveP384, ecdh.P384(), elliptic.P384(), "a335926aa319a27a1d00896a6773a4827acdac73", "TODOP384", 2},
}

type fieldID struct {
	FieldType asn1.ObjectIdentifier
	Prime     *big.Int
}

type curveCoefficients struct {
	A, B []byte
	Seed asn1.BitString
}

type specifiedECDomain struct {
	Version  int
	FieldID  fieldID
	Curve    curveCoefficients
	Base     []byte
	Order    *big.Int
	Cofactor int
}

type algorithmIdentifier struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters specifiedECDomain
}

type subjectPublicKeyInfo struct {
	Algorithm algorithmIdentifier
	PublicKey asn1.BitString
}

func uncompressedPoint(params *elliptic.CurveParams, x, y *big.Int) []byte {
	size := (params.BitSize + 7) / 8 //nolint:mnd
	point := make([]byte, 1+2*size)
	point[0] = 0x04
	x.FillBytes(point[1 : 1+size])
	y.FillBytes(point[1+size:])

	return point
}

func explicitSPKI(t *testing.T, curve testCurve, publicKey []byte) []byte {
	t.Helper()

	params := curve.elliptic.Params()
	size := (params.BitSize + 7) / 8                                             //nolint:mnd
	a := new(big.Int).Sub(params.P, big.NewInt(3)).FillBytes(make([]byte, size)) //nolint:mnd
	seed, err := hex.DecodeString(curve.seed)
	require.NoError(t, err)

	der, err := asn1.Marshal(subjectPublicKeyInfo{
		Algorithm: algorithmIdentifier{
			Algorithm: asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1},
			Parameters: specifiedECDomain{
				Version: 1,
				FieldID: fieldID{FieldType: asn1.ObjectIdentifier{1, 2, 840, 10045, 1, 1}, Prime: params.P},
				Curve: curveCoefficients{
					A:    a,
					B:    params.B.FillBytes(make([]byte, size)),
					Seed: asn1.BitString{Bytes: seed, BitLength: len(seed) * 8}, //nolint:mnd
				},
				Base:     uncompressedPoint(params, params.Gx, params.Gy),
				Order:    params.N,
				Cofactor: 1,
			},
		},
		PublicKey: asn1.BitString{Bytes: publicKey, BitLength: len(publicKey) * 8}, //nolint:mnd
	})
	require.NoError(t, err)

	return der
}

func compress(key []byte) []byte {
	size := (len(key) - 1) / 2 //nolint:mnd

	return append([]byte{0x02 | key[len(key)-1]&1}, key[1:1+size]...)
}

func decodeStripped(t *testing.T, value string) []byte {
	t.Helper()

	decoded, err := base64.RawStdEncoding.DecodeString(value)
	require.NoError(t, err)

	return decoded
}

// decryptString decrypts an encrypted string value (datatype 0).
func decryptString(t *testing.T, curve testCurve, appKey *ecdh.PrivateKey, encrypted string) string {
	t.Helper()

	parts := strings.Split(strings.TrimSuffix(encrypted, ":$"), ":")
	require.Len(t, parts, 5)
	require.Equal(t, curve.version, parts[1])

	iv, ephemeral, payload := decodeStripped(t, parts[2]), decodeStripped(t, parts[3]), decodeStripped(t, parts[4])

	x, y := elliptic.UnmarshalCompressed(curve.elliptic, ephemeral)
	require.NotNil(t, x, "the ephemeral key is not a compressed point on the curve")

	ephemeralUncompressed := uncompressedPoint(curve.elliptic.Params(), x, y)
	ephemeralKey, err := curve.ecdh.NewPublicKey(ephemeralUncompressed)
	require.NoError(t, err)

	shared, err := appKey.ECDH(ephemeralKey)
	require.NoError(t, err)

	kdfInput := append(append(shared, 0, 0, 0, 1), explicitSPKI(t, curve, ephemeralUncompressed)...)
	aesKey := sha256.Sum256(kdfInput)

	block, err := aes.NewCipher(aesKey[:])
	require.NoError(t, err)
	gcm, err := cipher.NewGCM(block)
	require.NoError(t, err)

	aad := append(append([]byte{curve.aadVersion}, ephemeral...), compress(appKey.PublicKey().Bytes())...)
	plaintext, err := gcm.Open(nil, iv, payload, aad)
	require.NoError(t, err)

	metadataLength := int(binary.LittleEndian.Uint16(plaintext))

	return string(plaintext[2+metadataLength:])
}

// startKeysServer serves the public keys of appKeys from /cages/key. A curve with no key is left out of the response.
func startKeysServer(t *testing.T, appKeys map[evervault.Curve]*ecdh.PrivateKey) *httptest.Server {
	t.Helper()

	keys := evervault.KeysResponse{TeamUUID: "test_team_uuid", EcdhKey: "k1_key"}

	if key, ok := appKeys[evervault.CurveP256]; ok {
		keys.EcdhP256Key = base64.StdEncoding.EncodeToString(compress(key.PublicKey().Bytes()))
		keys.EcdhP256KeyUncompressed = base64.StdEncoding.EncodeToString(key.PublicKey().Bytes())
	}

	if key, ok := appKeys[evervault.CurveP384]; ok {
		keys.EcdhP384Key = base64.StdEncoding.EncodeToString(compress(key.PublicKey().Bytes()))
		keys.EcdhP384KeyUncompressed = base64.StdEncoding.EncodeToString(key.PublicKey().Bytes())
	}

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(writer).Encode(keys); err != nil {
			http.Error(writer, err.Error(), http.StatusInternalServerError)
		}
	}))
	t.Cleanup(server.Close)

	return server
}

func generateAppKeys(t *testing.T) map[evervault.Curve]*ecdh.PrivateKey {
	t.Helper()

	appKeys := map[evervault.Curve]*ecdh.PrivateKey{}

	for _, curve := range testCurves {
		key, err := curve.ecdh.GenerateKey(rand.Reader)
		require.NoError(t, err)

		appKeys[curve.name] = key
	}

	return appKeys
}

func makeCurveClient(server *httptest.Server, curve evervault.Curve) (*evervault.Client, error) {
	return evervault.MakeCustomClient("test_app_uuid", "test_api_key", evervault.Config{
		EvAPIURL: server.URL,
		Curve:    curve,
	})
}

func TestMakeConfigDefaultsToP384(t *testing.T) {
	t.Parallel()

	require.Equal(t, evervault.CurveP384, evervault.MakeConfig().Curve)
}

func TestEncryptStringWithEachCurve(t *testing.T) {
	t.Parallel()

	appKeys := generateAppKeys(t)
	server := startKeysServer(t, appKeys)

	for _, curve := range testCurves {
		t.Run(string(curve.name), func(t *testing.T) {
			t.Parallel()

			client, err := makeCurveClient(server, curve.name)
			require.NoError(t, err)

			encrypted, err := client.EncryptString("Big Secret")
			require.NoError(t, err)
			require.Equal(t, "Big Secret", decryptString(t, curve, appKeys[curve.name], encrypted))
		})
	}
}

func TestEncryptStringUsesP384WhenCurveIsEmpty(t *testing.T) {
	t.Parallel()

	appKeys := generateAppKeys(t)
	client, err := makeCurveClient(startKeysServer(t, appKeys), "")
	require.NoError(t, err)

	encrypted, err := client.EncryptString("Big Secret")
	require.NoError(t, err)
	require.Equal(t, "Big Secret", decryptString(t, testCurves[1], appKeys[evervault.CurveP384], encrypted))
}

func TestMakeClientFailsWithoutAKeyForTheCurve(t *testing.T) {
	t.Parallel()

	appKeys := generateAppKeys(t)
	delete(appKeys, evervault.CurveP384)

	_, err := makeCurveClient(startKeysServer(t, appKeys), evervault.CurveP384)
	require.ErrorIs(t, err, evervault.ErrMissingCurveKey)
}

func TestMakeClientRejectsAnUnsupportedCurve(t *testing.T) {
	t.Parallel()

	_, err := makeCurveClient(startKeysServer(t, generateAppKeys(t)), "P-521")
	require.ErrorIs(t, err, evervault.ErrUnsupportedCurve)
}
