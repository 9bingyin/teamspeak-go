package crypto

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"sync"
)

const (
	keySizeBytes      = 16
	init1PacketType   = 8
	hashInputMetaSize = 6
	clientSaltByte    = 0x31
	serverSaltByte    = 0x30
)

// keyPool reuses 16-byte AES key buffers for packet crypto.
var keyPool = sync.Pool{
	New: func() any {
		buf := make([]byte, keySizeBytes)

		return &buf
	},
}

// AcquireKeyBuffer returns a 16-byte buffer from keyPool or allocates one.
func AcquireKeyBuffer() []byte {
	bufPtr, ok := keyPool.Get().(*[]byte)
	if !ok || bufPtr == nil {
		return make([]byte, keySizeBytes)
	}

	return *bufPtr
}

// ReleaseKeyBuffer returns buf to keyPool only if len(buf) is the AES key size.
func ReleaseKeyBuffer(buf []byte) {
	if len(buf) == keySizeBytes {
		keyPool.Put(&buf)
	}
}

// Precomputed dummy key/nonce matching the TS3 client pre-crypto placeholder.
var (
	dummyKey   = []byte("c:\\windows\\syste")
	dummyNonce = []byte("m\\firewall32.cpl")
)

// GetKeyNonce returns the AES key and nonce for a packet: SHA-256 over the
// direction, packet type, generation and IV struct, cached per generation, with
// the packet ID XORed into the key. dummy selects the fixed pre-crypto key.
// The caller must hand the key back with ReleaseKeyBuffer.
func (tc *Crypt) GetKeyNonce(
	fromServer bool,
	packetID uint16,
	generationID uint32,
	packetType byte,
	dummy bool,
) ([]byte, []byte) {
	if dummy {
		key := AcquireKeyBuffer()
		copy(key, dummyKey)

		return key, dummyNonce
	}

	cacheKey := makeCacheKey(fromServer, packetType, generationID)

	tc.keyMu.Lock()
	kn, ok := tc.cachedKeys[cacheKey]
	if !ok {
		hash := keyNonceHash(tc.ivStruct, fromServer, generationID, packetType)
		kn = KeyNonce{
			Key:   append([]byte(nil), hash[0:keySizeBytes]...),
			Nonce: append([]byte(nil), hash[keySizeBytes:2*keySizeBytes]...),
			Gen:   generationID,
		}
		tc.cachedKeys[cacheKey] = kn
	}
	tc.keyMu.Unlock()

	key := AcquireKeyBuffer()
	copy(key, kn.Key)
	var packetIDBytes [2]byte
	binary.BigEndian.PutUint16(packetIDBytes[:], packetID)
	key[0] ^= packetIDBytes[0]
	key[1] ^= packetIDBytes[1]

	return key, kn.Nonce
}

func keyNonceHash(iv []byte, fromServer bool, generationID uint32, packetType byte) [sha256.Size]byte {
	input := make([]byte, hashInputMetaSize+len(iv))
	input[0] = clientSaltByte
	if fromServer {
		input[0] = serverSaltByte
	}
	input[1] = packetType & packetTypeMask
	binary.BigEndian.PutUint32(input[2:6], generationID)
	copy(input[hashInputMetaSize:], iv)

	hash := sha256.Sum256(input)
	clear(input)

	return hash
}

const myTeamSpeakChallengeSuffix = "MyTeamSpeakID"

// MyTeamSpeakChallenge returns the account-signing message without exposing the
// session IV. It uses the server-direction type 8 derivation at generation zero.
func (tc *Crypt) MyTeamSpeakChallenge() ([sha256.Size + len(myTeamSpeakChallengeSuffix)]byte, bool) {
	var message [sha256.Size + len(myTeamSpeakChallengeSuffix)]byte
	tc.keyMu.Lock()
	defer tc.keyMu.Unlock()

	if !tc.InitComplete() || (len(tc.ivStruct) != 20 && len(tc.ivStruct) != 64) {
		return message, false
	}
	hash := keyNonceHash(tc.ivStruct, true, 0, init1PacketType)
	copy(message[:sha256.Size], hash[:])
	copy(message[sha256.Size:], myTeamSpeakChallengeSuffix)
	clear(hash[:])

	return message, true
}

var init1MAC = []byte("TS3INIT1")

// ErrFakeSignatureMismatch reports an unencrypted packet whose MAC is not the
// connection's fake signature.
var ErrFakeSignatureMismatch = errors.New("fake signature mismatch")

// Encrypt returns (ciphertext, MAC, err). Init1 and unencrypted packet types bypass EAX.
func (tc *Crypt) Encrypt(
	packetType byte,
	packetID uint16,
	generationID uint32,
	header, plaintext []byte,
	dummy bool,
	unencrypted bool,
) ([]byte, []byte, error) {
	if packetType == init1PacketType {
		return plaintext, init1MAC, nil
	}

	if unencrypted {
		sig := tc.FakeSignature()

		return plaintext, sig[:], nil
	}

	key, nonce := tc.GetKeyNonce(false, packetID, generationID, packetType, dummy)
	defer ReleaseKeyBuffer(key)

	eax, err := NewEAX(key)
	if err != nil {
		return nil, nil, err
	}
	ciphertext, mac, err := eax.Encrypt(nonce, header, plaintext)

	return ciphertext, mac, err
}

// Decrypt verifies and decrypts ciphertext; Init1 and unencrypted types pass through.
func (tc *Crypt) Decrypt(
	packetType byte,
	packetID uint16,
	generationID uint32,
	header, ciphertext, tag []byte,
	dummy bool,
	unencrypted bool,
) ([]byte, error) {
	if packetType == init1PacketType {
		return ciphertext, nil
	}

	if len(tag) < fakeSignatureSize {
		return nil, ErrFakeSignatureMismatch
	}
	if unencrypted {
		sig := tc.FakeSignature()
		if subtle.ConstantTimeCompare(tag[:fakeSignatureSize], sig[:]) != 1 {
			return nil, ErrFakeSignatureMismatch
		}

		return ciphertext, nil
	}

	key, nonce := tc.GetKeyNonce(true, packetID, generationID, packetType, dummy)
	defer ReleaseKeyBuffer(key)

	eax, err := NewEAX(key)
	if err != nil {
		return nil, err
	}

	return eax.Decrypt(nonce, header, ciphertext, tag)
}
