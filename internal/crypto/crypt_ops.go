package crypto

import (
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"sync"
)

const (
	aes128Size        = 16
	aes256Size        = 32
	init1PacketType   = 8
	hashInputMetaSize = 6
	clientSaltByte    = 0x31
	serverSaltByte    = 0x30
)

// Both cipher sizes share a pool; only the selected prefix is used.
var keyPool sync.Pool

// AcquireKeyBuffer returns a key buffer for the selected cipher.
func AcquireKeyBuffer(cipher Cipher) []byte {
	buf, _ := keyPool.Get().(*[aes256Size]byte)
	if buf == nil {
		buf = new([aes256Size]byte)
	}
	if cipher == AES256 {
		return buf[:]
	}

	return buf[:aes128Size]
}

// ReleaseKeyBuffer returns a packet key to the pool.
func ReleaseKeyBuffer(buf []byte) {
	if cap(buf) == aes256Size {
		key := (*[aes256Size]byte)(buf[:aes256Size])
		clear(key[:])
		keyPool.Put(key)
	}
}

// TS6 uses the first 32 or 64 bytes of this literal, without hashing or ID mixing.
const dummyMaterial = `c:\windows\system\firewall32.cpl;c:\windows\system32\firewallapi.dll`

// GetKeyNonce returns the AES key and nonce for a packet: hash the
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
	key := AcquireKeyBuffer(tc.cipher)
	size := len(key)
	if dummy {
		copy(key, dummyMaterial[:size])

		return key, []byte(dummyMaterial[size : 2*size])
	}

	cache := cacheKey{generationID, packetType & packetTypeMask, fromServer, tc.cipher}
	tc.keyMu.Lock()
	material := tc.cachedKeys[cache]
	if material == nil {
		material = keyNonceHash(tc.ivStruct, fromServer, generationID, packetType, tc.cipher)
		tc.cachedKeys[cache] = material
	}
	tc.keyMu.Unlock()

	copy(key, material[:size])
	var packetIDBytes [2]byte
	binary.BigEndian.PutUint16(packetIDBytes[:], packetID)
	key[0] ^= packetIDBytes[0]
	key[1] ^= packetIDBytes[1]

	return key, material[size:]
}

func keyNonceHash(iv []byte, fromServer bool, generationID uint32, packetType byte, cipher Cipher) []byte {
	input := make([]byte, hashInputMetaSize+len(iv))
	input[0] = clientSaltByte
	if fromServer {
		input[0] = serverSaltByte
	}
	input[1] = packetType & packetTypeMask
	binary.BigEndian.PutUint32(input[2:6], generationID)
	copy(input[hashInputMetaSize:], iv)

	defer clear(input)
	if cipher == AES256 {
		sum := sha512.Sum512(input)

		return sum[:]
	}
	sum := sha256.Sum256(input)

	return sum[:]
}

const myTeamSpeakChallengeSuffix = "MyTeamSpeakID"

// MyTeamSpeakChallenge returns the account-signing message without exposing the
// session IV. TS6 verifies authSign over the negotiated cipher's full key
// and nonce (server direction, type 8, ID and generation zero), followed by
// "MyTeamSpeakID".
func (tc *Crypt) MyTeamSpeakChallenge() ([]byte, bool) {
	tc.keyMu.Lock()
	defer tc.keyMu.Unlock()

	if !tc.InitComplete() || (len(tc.ivStruct) != 20 && len(tc.ivStruct) != 64) {
		return nil, false
	}
	hash := keyNonceHash(tc.ivStruct, true, 0, init1PacketType, tc.cipher)
	message := make([]byte, len(hash)+len(myTeamSpeakChallengeSuffix))
	copy(message, hash)
	copy(message[len(hash):], myTeamSpeakChallengeSuffix)
	clear(hash)

	return message, true
}

const init1MAC = "TS3INIT1"

// ErrFakeSignatureMismatch reports an invalid Init1 marker or fake signature.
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
		return plaintext, []byte(init1MAC), nil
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
		if string(tag) != init1MAC {
			return nil, ErrFakeSignatureMismatch
		}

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
