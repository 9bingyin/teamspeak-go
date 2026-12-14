package client

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/honeybbq/teamspeak-go/identity"
	"github.com/honeybbq/teamspeak-go/internal/crypto"
	"github.com/honeybbq/teamspeak-go/internal/transport"
	"github.com/honeybbq/teamspeak-go/internal/wire"
)

func syntheticMyTeamSpeakIdentity() MyTeamSpeakIdentity {
	// Scalar 1 has the standard Ed25519 base point as its public key.
	pub := bytes.Repeat([]byte{0x66}, 32)
	pub[0] = 0x58
	return MyTeamSpeakIdentity{
		ID:              append([]byte{1, 32}, bytes.Repeat([]byte{0x23}, 31)...),
		PublicKey:       pub,
		PrivateKey:      append([]byte{1}, make([]byte, 31)...),
		PublicSignature: append(bytes.Repeat([]byte{0x65}, 64), bytes.Repeat([]byte{0x42}, 112)...),
		CreationTime:    11671560475690139648,
	}
}

func TestMyTeamSpeakClientInitBindsEachConnection(t *testing.T) {
	account := syntheticMyTeamSpeakIdentity()
	opt := WithMyTeamSpeak(account)
	// The option may outlive the caller's decrypted data.
	clear(account.PrivateKey)
	c := newTestClient(t, opt)
	clear(account.ID)
	clear(account.PublicKey)
	clear(account.PublicSignature)
	account = syntheticMyTeamSpeakIdentity()

	var previousChallenge, previousSignature []byte
	for i, ivLen := range []int{20, 64, 64} {
		iv := bytes.Repeat([]byte{byte(i + 1)}, ivLen)
		cmd := sendTestMyTeamSpeakClientInit(t, c, iv)
		encode := base64.StdEncoding.EncodeToString
		for field, want := range map[string]string{
			"myTeamspeakId": encode(account.ID),
			"acTime":        "11671560475690139648",
			"userPubKey":    encode(account.PublicKey),
			"pubSign":       encode(account.PublicSignature[:64]),
			"pubSignCert":   encode(account.PublicSignature[64:]),
		} {
			if cmd.Params[field] != want {
				t.Errorf("attempt %d: unexpected %s", i, field)
			}
		}
		if cmd.Params["client_nickname"] != "TestBot" {
			t.Error("missing ordinary clientinit field")
		}
		if len(cmd.Params) != 20 {
			t.Errorf("clientinit has %d fields, want 20", len(cmd.Params))
		}
		const firstSignature = "jKDJDmjbigdQ/bZ2FTnHGDgnGuo/3V/d8RDCchX6t+QccY82IQAhKY2WOOr1rKYgeZRNPJvqK9Gq76Y5vNGsDQ=="
		if i == 0 && cmd.Params["authSign"] != firstSignature {
			t.Error("authSign differs from the scalar-nonce test vector")
		}
		sig, err := base64.StdEncoding.DecodeString(cmd.Params["authSign"])
		if err != nil || len(sig) != ed25519.SignatureSize {
			t.Fatalf("attempt %d: invalid authSign encoding or length", i)
		}
		digest := sha256.Sum256(append([]byte{0x30, 8, 0, 0, 0, 0}, iv...))
		challenge := append(digest[:], "MyTeamSpeakID"...)
		if !ed25519.Verify(account.PublicKey, challenge, sig) {
			t.Fatalf("attempt %d: authSign does not verify for this connection", i)
		}
		if i > 0 && (ed25519.Verify(account.PublicKey, challenge, previousSignature) ||
			ed25519.Verify(account.PublicKey, previousChallenge, sig)) {
			t.Fatal("authSign also verifies for a previous connection")
		}
		previousChallenge, previousSignature = challenge, sig
	}
}

func TestMyTeamSpeakClientInitWithoutOption(t *testing.T) {
	c := newTestClient(t)
	cmd := sendTestMyTeamSpeakClientInit(t, c, make([]byte, 20))
	for _, field := range []string{"myTeamspeakId", "acTime", "userPubKey", "authSign", "pubSign", "pubSignCert"} {
		if _, present := cmd.Params[field]; present {
			t.Errorf("clientinit without the option sent %s", field)
		}
	}
}

func TestMyTeamSpeakRefusesUnsupportedSessionIV(t *testing.T) {
	c := newTestClientInit(t, false, WithMyTeamSpeak(syntheticMyTeamSpeakIdentity()))
	markConnecting(c)
	if err := c.handler.TsCrypt.SetSharedSecret(make([]byte, 10), make([]byte, 11), make([]byte, 21)); err != nil {
		t.Fatal(err)
	}
	c.sendClientInit(c.handler)
	if err := waitWithin(t, c, time.Second); !errors.Is(err, ErrHandshake) || !errors.Is(err, errMyTeamSpeakChallenge) {
		t.Fatalf("Connect attempt = %v, want unsupported myTeamSpeak challenge", err)
	}
}

func sendTestMyTeamSpeakClientInit(t *testing.T, c *Client, iv []byte) *wire.Command {
	t.Helper()
	// As on reconnect, a new handler gets its own crypto state before clientinit.
	h := c.newHandler()
	conn, peer := newPipePair()
	if err := h.Start(conn); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.Close() })
	_ = readFromPipe(t, peer) // Init1
	if err := h.TsCrypt.SetSharedSecret(make([]byte, 10), make([]byte, len(iv)-10), iv); err != nil {
		t.Fatal(err)
	}
	c.sendClientInit(h)

	var data []byte
	for part := 0; ; part++ {
		pkt := readFromPipe(t, peer)
		packetType := byte(transport.PacketTypeCommand)
		if len(pkt) < 13 || pkt[12]&0x0f != packetType || pkt[12]&byte(transport.PacketFlagUnencrypted) != 0 {
			t.Fatal("expected an encrypted clientinit command packet")
		}
		key, nonce := h.TsCrypt.GetKeyNonce(false, binary.BigEndian.Uint16(pkt[8:10]), 0, packetType, false)
		eax, err := crypto.NewEAX(key)
		crypto.ReleaseKeyBuffer(key)
		if err != nil {
			t.Fatal(err)
		}
		payload, err := eax.Decrypt(nonce, pkt[8:13], pkt[13:], pkt[:8])
		if err != nil {
			t.Fatal(err)
		}
		data = append(data, payload...)
		boundary := pkt[12]&byte(transport.PacketFlagFragmented) != 0
		if (part == 0 && !boundary) || (part > 0 && boundary) {
			break
		}
	}
	cmd := wire.ParseCommand(string(data))
	if cmd == nil || cmd.Name != "clientinit" {
		t.Fatal("expected clientinit")
	}
	return cmd
}

func TestMyTeamSpeakRejectsInvalidIdentity(t *testing.T) {
	id, err := identity.Parse(testClientIdentity)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		change func(*MyTeamSpeakIdentity)
	}{
		{"short account ID", func(a *MyTeamSpeakIdentity) { a.ID = a.ID[:32] }},
		{"zero creation time", func(a *MyTeamSpeakIdentity) { a.CreationTime = 0 }},
		{"short public key", func(a *MyTeamSpeakIdentity) { a.PublicKey = a.PublicKey[:31] }},
		{"short scalar", func(a *MyTeamSpeakIdentity) { a.PrivateKey = a.PrivateKey[:31] }},
		{"wrong scalar", func(a *MyTeamSpeakIdentity) { a.PrivateKey[0] = 2 }},
		{"identity point", func(a *MyTeamSpeakIdentity) {
			clear(a.PrivateKey)
			clear(a.PublicKey)
			a.PublicKey[0] = 1
		}},
		{"missing certificate", func(a *MyTeamSpeakIdentity) { a.PublicSignature = a.PublicSignature[:64] }},
		{"wrong certificate length", func(a *MyTeamSpeakIdentity) { a.PublicSignature = a.PublicSignature[:175] }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			account := syntheticMyTeamSpeakIdentity()
			tc.change(&account)
			if _, err := New(id, unitTestServerAddr, "TestBot", WithMyTeamSpeak(account)); !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("New error = %v, want ErrInvalidConfig", err)
			}
		})
	}
}

func TestMyTeamSpeakIdentityRedactsPrivateKey(t *testing.T) {
	account := syntheticMyTeamSpeakIdentity()
	copy(account.PrivateKey, "myteamspeak-test-secret-material")
	secret := account.PrivateKey
	encoded, err := json.Marshal(account)
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	slog.New(slog.NewJSONHandler(&logs, nil)).Info("format identity", slog.Any("account", account))
	for _, out := range []string{string(encoded), fmt.Sprintf("%v %+v %#v %x", account, account, account, account), logs.String()} {
		for _, marker := range []string{string(secret), fmt.Sprint(secret), hex.EncodeToString(secret), base64.StdEncoding.EncodeToString(secret)} {
			if strings.Contains(out, marker) {
				t.Fatal("formatted identity exposes the private key")
			}
		}
	}
}
