package client

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	teamspeak "github.com/honeybbq/teamspeak-go"
	"github.com/honeybbq/teamspeak-go/internal/crypto"
	"github.com/honeybbq/teamspeak-go/internal/transport"
)

func voicePacket(speakerID uint16, codec byte, audio []byte) *transport.Packet {
	data := make([]byte, 5+len(audio))
	binary.BigEndian.PutUint16(data[0:2], 1) // voice packet ID
	binary.BigEndian.PutUint16(data[2:4], speakerID)
	data[4] = codec
	copy(data[5:], audio)

	return &transport.Packet{Data: data}
}

func TestHandleVoicePacket_DispatchesSpeakerAndAudio(t *testing.T) {
	c := newTestClient(t)
	r := newReceiver(t, c, 0)

	audio := []byte{0xaa, 0xbb, 0xcc}
	c.handleVoicePacket(voicePacket(42, 5, audio))

	var vp VoicePacket
	if !r.TryRead(&vp) {
		t.Fatal("the receiver got no packet")
	}
	if vp.ClientID != 42 || vp.Codec != 5 || len(vp.Data) != len(audio) {
		t.Errorf("got clid=%d codec=%d data=% x", vp.ClientID, vp.Codec, vp.Data)
	}
}

// The server relays a client's empty frame, its end of speech, as a packet with
// the header alone; it reaches receivers with empty Data.
func TestHandleVoicePacket_DeliversEndOfSpeechAsEmptyData(t *testing.T) {
	c := newTestClient(t)
	r := newReceiver(t, c, 0)

	c.handleVoicePacket(voicePacket(42, 4, nil))

	var vp VoicePacket
	if !r.TryRead(&vp) {
		t.Fatal("the receiver got no packet for an empty frame")
	}
	if vp.ClientID != 42 || vp.Codec != 4 || len(vp.Data) != 0 {
		t.Errorf("got clid=%d codec=%d data=% x", vp.ClientID, vp.Codec, vp.Data)
	}
}

func TestHandleVoicePacket_IgnoresOwnAudio(t *testing.T) {
	c := newTestClient(t)
	c.mu.Lock()
	c.clid = 7
	c.mu.Unlock()
	r := newReceiver(t, c, 0)

	c.handleVoicePacket(voicePacket(7, 5, []byte{1, 2}))

	var vp VoicePacket
	if r.TryRead(&vp) {
		t.Errorf("own audio should be ignored, got %+v", vp)
	}
}

func TestHandleVoicePacket_IgnoresTruncatedPackets(t *testing.T) {
	c := newTestClient(t)
	r := newReceiver(t, c, 0)

	c.handleVoicePacket(&transport.Packet{Data: []byte{0, 1, 2}})

	var vp VoicePacket
	if r.TryRead(&vp) {
		t.Errorf("a truncated packet reached the receiver: %+v", vp)
	}
}

func newVoiceTestClientWithPipe(t *testing.T, opts ...Option) (*Client, *pipePair) {
	t.Helper()
	c, server := newTestClientWithPipe(t, opts...)
	completeCryptoInit(t, c.handler)
	c.mu.Lock()
	c.status = StatusConnected
	c.mu.Unlock()
	_ = readFromPipe(t, server) // Init1 from Start

	return c, server
}

// Complete datagrams from Python hashlib and PyCryptodome AES.MODE_EAX,
// mac_len=8, with the zero IV from completeCryptoInit and client ID zero.
func TestEncryptedAudioDatagrams(t *testing.T) {
	for cipher, v := range map[Cipher]struct {
		voice, direct, group string
	}{
		CipherAES128: {
			"91d08a1fdf61fd83000000000006633d540ab8",
			"f2e56dc2762d284effff000001cbf1ccaf5b519dc223128ca29685b9033bd7",
			"1dcf3442f1f4dda80000000021c02c359982950221693cf3d4bf"},
		CipherAES256: {
			"896dbb8e2bd589ae00000000006087578e4b57",
			"74cd6f04c9110281ffff0000012d57ddde2b65fae245482421b99f3e663cb3",
			"69986187fc73f40100000000219ee7028cd244efc162b7ead6df"},
	} {
		c, peer := newVoiceTestClientWithPipe(t, WithCipher(cipher))
		c.SeedVoiceCounterForTest(true, 65535, 0)
		check := func(want string, err error) {
			t.Helper()
			if err != nil {
				t.Fatal(err)
			}
			if got := hex.EncodeToString(readFromPipe(t, peer)); got != want {
				t.Errorf("cipher %d: got %s, want %s", cipher, got, want)
			}
		}
		frame := []byte{0xf8, 0xff, 0xfe}
		opts := VoiceOptions{Encrypt: true}
		targets := WhisperTargets{
			Clients:  []teamspeak.ClientID{0x0102},
			Channels: []teamspeak.ChannelID{0x0102030405060708},
		}
		check(v.voice, c.SendVoice(frame, teamspeak.CodecOpusVoice, opts))
		check(v.direct, c.SendWhisper(frame, targets, teamspeak.CodecOpusVoice, opts))
		group := WhisperToAllClients(GroupWhisperCurrentChannel)
		check(v.group, c.SendGroupWhisper(nil, group, teamspeak.CodecOpusVoice, opts))
	}
}

func TestSendVoiceEncrypted(t *testing.T) {
	c, peer := newVoiceTestClientWithPipe(t)
	c.SeedVoiceCounterForTest(false, 65534, 0)
	oversize := make([]byte, MaxVoiceFrameSize+1)
	oversizeErr := c.SendVoiceEncrypted(oversize, teamspeak.CodecOpusVoice)
	if !errors.Is(oversizeErr, ErrVoiceFrameTooLarge) {
		t.Fatalf("oversized frame: %v", oversizeErr)
	}

	for i, frame := range []struct {
		data  []byte
		codec teamspeak.Codec
	}{
		{[]byte{0xf8, 0xff, 0xfe}, teamspeak.CodecOpusVoice},
		{bytes.Repeat([]byte{0x63}, MaxVoiceFrameSize), teamspeak.CodecOpusVoice},
		{nil, teamspeak.CodecOpusVoice},
		{[]byte{0xfc, 0xff, 0xfe}, teamspeak.CodecOpusMusic},
	} {
		err := c.SendVoiceEncrypted(frame.data, frame.codec)
		if err != nil {
			t.Fatal(err)
		}
		pkt := readFromPipe(t, peer)
		id, gen := uint16(65534+i), uint32((65534+i)>>16)
		if len(pkt) != len(frame.data)+16 || pkt[12] != byte(transport.PacketTypeVoice) ||
			binary.BigEndian.Uint16(pkt[8:10]) != id {
			t.Fatalf("frame %d: unexpected header or size: %x", i, pkt)
		}

		key, nonce := c.handler.TsCrypt.GetKeyNonce(false, id, gen, byte(transport.PacketTypeVoice), false)
		eax, err := crypto.NewEAX(key)
		crypto.ReleaseKeyBuffer(key)
		if err != nil {
			t.Fatal(err)
		}
		data, err := eax.Decrypt(nonce, pkt[8:13], pkt[13:], pkt[:8])
		if err != nil {
			t.Fatal(err)
		}
		if binary.BigEndian.Uint16(data) != id || data[2] != byte(frame.codec) || !bytes.Equal(data[3:], frame.data) {
			t.Fatalf("frame %d: unexpected decrypted payload: %x", i, data)
		}
		pkt[13] ^= 1
		_, err = eax.Decrypt(nonce, pkt[8:13], pkt[13:], pkt[:8])
		if err == nil {
			t.Fatal("accepted a modified voice packet")
		}
	}
}

func TestSendVoice_MaxFrameSizeAndEmptyFrame(t *testing.T) {
	if MaxVoiceFrameSize != 484 {
		t.Fatalf("MaxVoiceFrameSize = %d, want 484", MaxVoiceFrameSize)
	}
	c, server := newVoiceTestClientWithPipe(t)

	err := c.SendVoice(make([]byte, MaxVoiceFrameSize), teamspeak.CodecOpusVoice, VoiceOptions{})
	if err != nil {
		t.Fatalf("SendVoice(484): %v", err)
	}
	if pkt := readFromPipe(t, server); len(pkt) != transport.MaxOutPacketSize {
		t.Errorf("484-byte frame datagram len = %d, want %d", len(pkt), transport.MaxOutPacketSize)
	}

	for _, empty := range [][]byte{nil, {}} {
		err = c.SendVoice(empty, teamspeak.CodecOpusVoice, VoiceOptions{})
		if err != nil {
			t.Fatalf("SendVoice(empty): %v", err)
		}
		if pkt := readFromPipe(t, server); len(pkt) != 16 {
			t.Errorf("empty frame datagram len = %d, want 16", len(pkt))
		}
	}
}

func TestSendVoice_RejectsOversizedFrameWithoutSendingOrAdvancingID(t *testing.T) {
	c, server := newVoiceTestClientWithPipe(t)

	err := c.SendVoice(make([]byte, 10), teamspeak.CodecOpusVoice, VoiceOptions{})
	if err != nil {
		t.Fatalf("first SendVoice: %v", err)
	}
	first := readFromPipe(t, server)
	firstID := binary.BigEndian.Uint16(first[13:15])

	for _, size := range []int{MaxVoiceFrameSize + 1, 633} {
		err = c.SendVoice(make([]byte, size), teamspeak.CodecOpusVoice, VoiceOptions{})
		if !errors.Is(err, ErrVoiceFrameTooLarge) {
			t.Errorf("SendVoice(%d) err = %v, want ErrVoiceFrameTooLarge", size, err)
		}
		if err == nil || !strings.Contains(err.Error(), "at most 484") {
			t.Errorf("SendVoice(%d) err = %v, want message mentioning 'at most 484'", size, err)
		}
	}

	select {
	case unexpected := <-server.recv:
		t.Fatalf("oversized SendVoice sent a %d-byte datagram", len(unexpected))
	case <-time.After(50 * time.Millisecond):
	}

	err = c.SendVoice(make([]byte, 10), teamspeak.CodecOpusVoice, VoiceOptions{})
	if err != nil {
		t.Fatalf("second SendVoice: %v", err)
	}
	second := readFromPipe(t, server)
	if secondID := binary.BigEndian.Uint16(second[13:15]); secondID != firstID+1 {
		t.Errorf("voice ID after refused frames = %d, want %d", secondID, firstID+1)
	}
}
