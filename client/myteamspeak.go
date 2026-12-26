package client

import (
	"crypto/ed25519"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"log/slog"
	"strconv"

	"github.com/honeybbq/teamspeak-go/internal/crypto"
	"github.com/oasisprotocol/curve25519-voi/curve"
	"github.com/oasisprotocol/curve25519-voi/curve/scalar"
)

const (
	myTeamSpeakIDSize          = 33
	myTeamSpeakCertificateSize = 112
)

// MyTeamSpeakIdentity holds the voice authentication material issued for a
// signed-in myTeamSpeak account.
type MyTeamSpeakIdentity struct {
	// ID is the 33-byte account ID issued at login.
	ID []byte
	// PublicKey is the 32-byte Ed25519 account public key.
	PublicKey []byte
	// PrivateKey is the decrypted 32-byte little-endian Ed25519 scalar, not
	// a seed. It is omitted from JSON.
	PrivateKey []byte `json:"-"`
	// PublicSignature is the 64-byte account signature followed by its
	// 112-byte certificate.
	PublicSignature []byte
	// CreationTime is already in wire form; the client sends it as unsigned
	// decimal unchanged.
	CreationTime uint64
}

// String describes the identity without its authentication material.
func (MyTeamSpeakIdentity) String() string { return "myTeamSpeak identity (redacted)" }

// GoString is String, so %#v redacts too.
func (id MyTeamSpeakIdentity) GoString() string { return id.String() }

// LogValue describes the identity to log/slog without its authentication material.
func (id MyTeamSpeakIdentity) LogValue() slog.Value { return slog.StringValue(id.String()) }

// WithMyTeamSpeak authenticates to the voice server with a signed-in account
// on every connection, including reconnects. It copies the material when
// called. New returns ErrInvalidConfig for malformed material or a mismatched
// key pair. The server verifies the account signature and certificate.
func WithMyTeamSpeak(identity MyTeamSpeakIdentity) Option {
	return &myTeamSpeakOption{account: newMyTeamSpeakAccount(identity)}
}

type myTeamSpeakOption struct {
	account *myTeamSpeakAccount
}

func (o *myTeamSpeakOption) apply(c *Client) { c.clientInitOptions.myTeamSpeak = o }

var errMyTeamSpeakChallenge = errors.New("myTeamSpeak authentication requires a supported session IV")

type myTeamSpeakAccount struct {
	fields     [5][2]string
	privateKey [scalar.ScalarSize]byte
	publicKey  [ed25519.PublicKeySize]byte
}

func newMyTeamSpeakAccount(id MyTeamSpeakIdentity) *myTeamSpeakAccount {
	if len(id.ID) != myTeamSpeakIDSize || id.CreationTime == 0 ||
		len(id.PublicKey) != ed25519.PublicKeySize || len(id.PrivateKey) != scalar.ScalarSize ||
		len(id.PublicSignature) != ed25519.SignatureSize+myTeamSpeakCertificateSize {
		return nil
	}

	var secret, zero scalar.Scalar
	_, _ = secret.SetBytesModOrder(id.PrivateKey) // length checked above
	if secret.Equal(&zero) == 1 {
		return nil
	}
	pub := myTeamSpeakBasepoint(&secret)
	secret.Zero()
	if subtle.ConstantTimeCompare(pub[:], id.PublicKey) != 1 {
		return nil
	}

	encode := base64.StdEncoding.EncodeToString

	return &myTeamSpeakAccount{
		privateKey: [scalar.ScalarSize]byte(id.PrivateKey),
		publicKey:  pub,
		fields: [5][2]string{
			{"myTeamspeakId", encode(id.ID)},
			{"acTime", strconv.FormatUint(id.CreationTime, 10)},
			{"userPubKey", encode(pub[:])},
			{"pubSign", encode(id.PublicSignature[:ed25519.SignatureSize])},
			{"pubSignCert", encode(id.PublicSignature[ed25519.SignatureSize:])},
		},
	}
}

func (a *myTeamSpeakAccount) clientInitFields(tc *crypto.Crypt) ([][2]string, error) {
	message, ok := tc.MyTeamSpeakChallenge()
	if !ok {
		return nil, errMyTeamSpeakChallenge
	}

	var secret, nonce, k scalar.Scalar
	_, _ = secret.SetBytesModOrder(a.privateKey[:])

	// Use the already-expanded scalar: r = SHA-512(scalar || message) mod L.
	var nonceInput [scalar.ScalarSize + len(message)]byte
	copy(nonceInput[:], a.privateKey[:])
	copy(nonceInput[scalar.ScalarSize:], message[:])
	digest := sha512.Sum512(nonceInput[:])
	clear(nonceInput[:])
	_, _ = nonce.SetBytesModOrderWide(digest[:])
	clear(digest[:])
	r := myTeamSpeakBasepoint(&nonce)

	var challengeInput [ed25519.SignatureSize + len(message)]byte
	copy(challengeInput[:], r[:])
	copy(challengeInput[ed25519.PublicKeySize:], a.publicKey[:])
	copy(challengeInput[ed25519.SignatureSize:], message[:])
	digest = sha512.Sum512(challengeInput[:])
	clear(challengeInput[:])
	clear(message[:])
	_, _ = k.SetBytesModOrderWide(digest[:])
	clear(digest[:])

	// S = r + k*a mod L.
	k.Mul(&k, &secret).Add(&k, &nonce)
	var sig [ed25519.SignatureSize]byte
	copy(sig[:ed25519.PublicKeySize], r[:])
	_ = k.ToBytes(sig[ed25519.PublicKeySize:])
	secret.Zero()
	nonce.Zero()
	k.Zero()

	return append(a.fields[:], [2]string{"authSign", base64.StdEncoding.EncodeToString(sig[:])}), nil
}

func myTeamSpeakBasepoint(s *scalar.Scalar) curve.CompressedEdwardsY {
	var p curve.EdwardsPoint
	p.MulBasepoint(curve.ED25519_BASEPOINT_TABLE, s)
	var compressed curve.CompressedEdwardsY
	compressed.SetEdwardsPoint(&p)

	return compressed
}
