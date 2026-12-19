package crypto

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/evervault/evervault-go/internal/datatypes"
)

const (
	nonceSize = 12
	// The DER encoding of a SubjectPublicKeyInfo with explicit curve parameters, up to the public key bytes.
	p256ANS1Prefix = "3082014b3082010306072a8648ce3d02013081f7020101302c06072a8648ce3d0101022100ffffffff000000010000" +
		"00000000000000000000ffffffffffffffffffffffff305b0420ffffffff00000001000000000000000000000000fffffffffffffffff" +
		"ffffffc04205ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b031500c49d360886e704936a6678e1139d" +
		"26b7819f7e900441046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0" +
		"f9e162bce33576b315ececbb6406837bf51f5022100ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc63255102" +
		"0101034200"
	p384ANS1Prefix = "308201cc3082016406072a8648ce3d020130820157020101303c06072a8648ce3d0101023100ffffffffffffffffff" +
		"fffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff307b0430ffffffffffffffffffffff" +
		"fffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000fffffffc0430b3312fa7e23ee7e4988e056be3f82d" +
		"19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef031500a335926aa319a27a1d00896a6773a4827acd" +
		"ac73046104aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab736" +
		"17de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f023100ffffffff" +
		"ffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973020101036200"

	metadataOffsetLength                          = 0x02
	lengthOfTwoMetadataItems                      = 0x82
	lengthOfThreeMetadataItems                    = 0x83
	lengthOfFixedLengthStringWith2Bytes           = 0xa2
	encryptionOrigin                              = 0x09
	defaultRoleNameLength                         = 0xa0
	binaryRepresentationOfFourByteUnsignedInteger = 0xce
)

// Curve holds what the client needs to encrypt with one elliptic curve.
type Curve struct {
	// ECDH is the curve for key generation and key agreement.
	ECDH ecdh.Curve
	// Version is the version segment of an encrypted string.
	Version string
	// AADVersionNumber is the low 4 bits of the first byte of the additional authenticated data.
	AADVersionNumber int
	asn1Prefix       string
}

// P256 encrypts with NIST P-256.
var P256 = Curve{ECDH: ecdh.P256(), Version: "QkTC", AADVersionNumber: 1, asn1Prefix: p256ANS1Prefix}

// P384 encrypts with NIST P-384.
//
// TODO(P-384): the version "TODOP384" and the AAD version number 2 are placeholders. The backend has not defined
// the P-384 ciphertext format yet. Replace them with the values that the backend uses before this ships.
var P384 = Curve{ECDH: ecdh.P384(), Version: "TODOP384", AADVersionNumber: 2, asn1Prefix: p384ANS1Prefix}

// DeriveKDFAESKey derives an AES key using the given public key and shared ECDH secret.
// TODO(P-384): confirm the KDF hash for P-384 with the backend. This uses SHA-256 for every curve.
func DeriveKDFAESKey(curve Curve, publicKey, sharedECDHSecret []byte) ([]byte, error) {
	padding := []byte{0x00, 0x00, 0x00, 0x01}
	hash := sha256.New()
	hexEncodedEphemeralPublicKey := hex.EncodeToString(publicKey)
	ANS1EncodedPublicKey := curve.asn1Prefix + hexEncodedEphemeralPublicKey

	encodedANS1EncodedPublicKey, err := hex.DecodeString(ANS1EncodedPublicKey)
	if err != nil {
		return nil, fmt.Errorf("error decoding public key %w", err)
	}

	concatenatedArray := append(append(sharedECDHSecret, padding...), encodedANS1EncodedPublicKey...)
	hash.Write(concatenatedArray)

	return hash.Sum(nil), nil
}

// CompressPublicKey compresses the given uncompressed public key (0x04 || X || Y) of any curve.
func CompressPublicKey(keyToCompress []byte) []byte {
	coordinateLength := (len(keyToCompress) - 1) / 2 //nolint:mnd

	var prefix byte
	if keyToCompress[len(keyToCompress)-1]%2 == 0 {
		prefix = 0x02
	} else {
		prefix = 0x03
	}

	return append([]byte{prefix}, keyToCompress[1:1+coordinateLength]...)
}

func CreateV2Aad(
	curve Curve, datatype datatypes.Datatype, ephemeralPublicKey, appPublicKey []byte,
) (bytes.Buffer, error) {
	const (
		shiftAmount = 4
	)

	dataTypeNumber := 0
	switch datatype {
	case datatypes.Number:
		dataTypeNumber = 1
	case datatypes.Boolean:
		dataTypeNumber = 2
	}

	versionNumber := curve.AADVersionNumber

	var buffer bytes.Buffer

	b := byte(0x00 | (dataTypeNumber << shiftAmount) | versionNumber)

	err := binary.Write(&buffer, binary.LittleEndian, b)
	if err != nil {
		return buffer, fmt.Errorf("error writing buffer %w", err)
	}

	buffer.Write(ephemeralPublicKey)
	buffer.Write(appPublicKey)

	return buffer, nil
}

// EncryptValue encrypts the given value using AES encryption.
func EncryptValue(
	curve Curve, aesKey, ephemeralPublicKey, appPublicKey []byte, value, role string, datatype datatypes.Datatype,
) (string, error) {
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return "", fmt.Errorf("unable to create cipher %w", err)
	}

	nonce := make([]byte, nonceSize)
	if _, err = io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("unable seed rand values %w", err)
	}

	aesgcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("unable to encrypt block %w", err)
	}

	metadata, err := buildEncodedMetadata(role)
	if err != nil {
		return "", fmt.Errorf("unable to build metadata %w", err)
	}

	// Get the concatenated result as a byte slice
	metadataOffset := make([]byte, metadataOffsetLength)
	//nolint:gosec
	binary.LittleEndian.PutUint16(metadataOffset, uint16(len(metadata)))

	var buffer bytes.Buffer

	buffer.Write(metadataOffset)
	buffer.Write(metadata)
	buffer.WriteString(value)
	valueWithMetadata := buffer.Bytes()

	v2Aad, err := CreateV2Aad(curve, datatype, ephemeralPublicKey, appPublicKey)
	if err != nil {
		return "", fmt.Errorf("unable to create v2 aad %w", err)
	}

	ciphertext := aesgcm.Seal(nil, nonce, valueWithMetadata, v2Aad.Bytes())

	return evFormat(curve.Version, ciphertext, nonce, ephemeralPublicKey, datatype), nil
}

func buildEncodedMetadata(role string) ([]byte, error) {
	var buffer bytes.Buffer

	// Binary representation of a fixed map with 2 or 3 items, followed by the key-value pairs.
	if role == "" {
		err := binary.Write(&buffer, binary.BigEndian, byte(lengthOfTwoMetadataItems))
		if err != nil {
			return nil, fmt.Errorf("error building metadata %w", err)
		}
	} else {
		err := binary.Write(&buffer, binary.BigEndian, byte(lengthOfThreeMetadataItems))
		if err != nil {
			return nil, fmt.Errorf("error building metadata %w", err)
		}

		err = encodeRole(&buffer, role)
		if err != nil {
			return nil, err
		}
	}

	err := encodeEncryptionOrigin(&buffer)
	if err != nil {
		return nil, err
	}

	err = encodeEncryptionTimestamp(&buffer)
	if err != nil {
		return nil, err
	}

	return buffer.Bytes(), nil
}

func encodeEncryptionTimestamp(buffer *bytes.Buffer) error {
	// "et" (encryption timestamp) => current time
	// Binary representation for a fixed string of length 2, followed by `et`
	err := binary.Write(buffer, binary.BigEndian, byte(lengthOfFixedLengthStringWith2Bytes))
	if err != nil {
		return fmt.Errorf("error building metadata %w", err)
	}

	_, err = buffer.WriteString("et")
	if err != nil {
		return fmt.Errorf("error building metadata %w", err)
	}

	// Binary representation for a 4-byte unsigned integer (uint 32), followed by the epoch time
	err = binary.Write(buffer, binary.BigEndian, byte(binaryRepresentationOfFourByteUnsignedInteger))
	if err != nil {
		return fmt.Errorf("error building metadata %w", err)
	}

	// Get the current time and convert it to Unix timestamp (seconds since Jan 1, 1970)
	//nolint:gosec
	currentTime := uint32(time.Now().Unix())

	err = binary.Write(buffer, binary.BigEndian, currentTime)
	if err != nil {
		return fmt.Errorf("error building metadata %w", err)
	}

	return nil
}

func encodeEncryptionOrigin(buffer *bytes.Buffer) error {
	// "eo" (encryption origin) => 9 (Go SDK)
	// Binary representation for a fixed string of length 2, followed by `eo`
	err := binary.Write(buffer, binary.BigEndian, byte(lengthOfFixedLengthStringWith2Bytes))
	if err != nil {
		return fmt.Errorf("error building metadata %w", err)
	}

	_, err = buffer.WriteString("eo")
	if err != nil {
		return fmt.Errorf("error building metadata %w", err)
	}

	// Binary representation for the integer 9
	err = binary.Write(buffer, binary.BigEndian, byte(encryptionOrigin))
	if err != nil {
		return fmt.Errorf("error building metadata %w", err)
	}

	return nil
}

func encodeRole(buffer *bytes.Buffer, role string) error {
	// `dr` (data role) => role_name
	// Binary representation for a fixed string of length 2, followed by `dr`
	err := binary.Write(buffer, binary.BigEndian, byte(lengthOfFixedLengthStringWith2Bytes))
	if err != nil {
		return fmt.Errorf("error building metadata %w", err)
	}

	_, err = buffer.WriteString("dr")
	if err != nil {
		return fmt.Errorf("error building metadata %w", err)
	}

	// Binary representation for a fixed string of role name length, followed by the role name itself.
	err = binary.Write(buffer, binary.BigEndian, byte(defaultRoleNameLength|len(role)))
	if err != nil {
		return fmt.Errorf("error building metadata %w", err)
	}

	_, err = buffer.WriteString(role)
	if err != nil {
		return fmt.Errorf("error building metadata %w", err)
	}

	return nil
}

// evFormat formats the cipher text, IV, public key, and datatype into an "ev" formatted string.
func evFormat(version string, cipherText, iv, publicKey []byte, datatype datatypes.Datatype) string {
	formattedString := "ev:" + version + ":"

	if datatype != datatypes.String {
		if datatype == datatypes.Number {
			formattedString += "number:"
		} else {
			formattedString += "boolean:"
		}
	}

	formattedString += fmt.Sprintf("%s:%s:%s:$",
		base64EncodeStripped(iv),
		base64EncodeStripped(publicKey),
		base64EncodeStripped(cipherText),
	)

	return formattedString
}

// base64EncodeStripped encodes the given byte slice to base64 and removes padding characters.
func base64EncodeStripped(s []byte) string {
	encoded := base64.StdEncoding.EncodeToString(s)
	return strings.TrimRight(encoded, "=")
}
