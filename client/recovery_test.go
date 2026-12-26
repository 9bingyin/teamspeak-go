package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	teamspeak "github.com/honeybbq/teamspeak-go"
	"github.com/honeybbq/teamspeak-go/internal/crypto"
	"github.com/honeybbq/teamspeak-go/internal/transport"
)

// recoveryConn models the caller-owned socket across successive adapters.
// The test changes the network only while the client is quiescent.
type recoveryConn struct {
	net.PacketConn
	*testConn

	remote     atomic.Pointer[net.UDPAddr]
	ping       []byte
	failWrites atomic.Bool
	voices     int
}

func (p *recoveryConn) LocalAddr() net.Addr { return nil }
func (p *recoveryConn) Close() error        { panic("closed the caller's socket") }

func (p *recoveryConn) SetReadDeadline(d time.Time) error {
	if d.IsZero() {
		p.testConn = newTestConn()

		return nil
	}

	return p.testConn.Close()
}

func (p *recoveryConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, err := p.Read(b)
	if err != nil {
		return 0, nil, err
	}

	return n, p.remote.Load(), nil
}

func (p *recoveryConn) WriteTo(b []byte, remote net.Addr) (int, error) {
	if p.failWrites.Load() {
		return 0, io.ErrClosedPipe
	}
	switch transport.PacketType(b[12] & 0xf) {
	case transport.PacketTypeInit1:
		addr, ok := remote.(*net.UDPAddr)
		if !ok {
			return 0, net.InvalidAddrError("expected a UDP address")
		}
		p.remote.Store(addr)
	case transport.PacketTypePing:
		p.ping = append([]byte(nil), b[8:10]...)
	case transport.PacketTypeVoice:
		p.voices++
	case transport.PacketTypeVoiceWhisper, transport.PacketTypeCommand, transport.PacketTypeCommandLow,
		transport.PacketTypePong, transport.PacketTypeAck, transport.PacketTypeAckLow:
	}

	return len(b), nil
}

func (p *recoveryConn) deliver(h *transport.PacketHandler, kind transport.PacketType, data []byte) {
	sig := h.TsCrypt.FakeSignature()
	raw := append(sig[:], 0, 0, byte(kind)|byte(transport.PacketFlagUnencrypted))
	p.buf <- append(raw, data...)
	synctest.Wait()
}

func startRecovery(t *testing.T, opts ...Option) (*Client, *recoveryConn, <-chan error) {
	t.Helper()
	p := &recoveryConn{}
	defaults := []Option{WithPacketConn(p), WithResolver(fixedResolver(unitTestServerAddr))}
	c := mustNew(t, mustIdentity(t), "TestBot", slices.Concat(defaults, opts)...)
	t.Cleanup(func() { _ = c.Disconnect(context.Background()) })
	result := make(chan error, 1)
	go func() { result <- c.Connect(t.Context()) }()
	synctest.Wait()
	if p.remote.Load() == nil {
		t.Fatal("no initial handshake packet")
	}

	return c, p, result
}

func TestHandshakeWriteFailure(t *testing.T) {
	for _, step := range []string{"clientinit", "init1"} {
		t.Run(step, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c, p, result := startRecovery(t)
				p.failWrites.Store(true)
				h := c.currentHandler()
				if step == "clientinit" {
					completeCryptoInit(t, h)
					c.sendClientInit(h)
				} else {
					c.answerInit1(h, make([]byte, 21))
				}
				synctest.Wait()
				select {
				case err := <-result:
					if !errors.Is(err, ErrHandshake) || !errors.Is(err, io.ErrClosedPipe) {
						t.Fatalf("Connect: %v", err)
					}
				default:
					t.Fatal("Connect still waiting after a handshake write failure")
				}
			})
		})
	}
}

func finishRecovery(t *testing.T, c *Client, welcome bool) *transport.PacketHandler {
	t.Helper()
	h := c.currentHandler()
	h.ReceivedFinalInitAck()
	completeCryptoInit(t, h)
	c.handleCommand(h, "initserver aclid=9")
	if welcome {
		c.handleCommand(h, "channellistfinished")
	}
	synctest.Wait()

	return h
}

func TestRecoveryHealth(t *testing.T) {
	for _, mode := range []string{"blackhole", "one-way", "write errors", "welcome", "quiet", "jitter", "delayed pong"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c, p, result := startRecovery(t, WithConnectionTimeouts(16*time.Second, 11*time.Second))
				var cause error
				c.OnDisconnected(func(e DisconnectedEvent) { cause = e.Err })
				h := finishRecovery(t, c, mode != "welcome")
				err := <-result
				if err != nil {
					t.Fatal(err)
				}
				simulateRecoveryPings(t, p, h, mode)
				if mode == "quiet" || mode == "jitter" {
					if c.Status() != StatusConnected {
						t.Fatalf("quiet session dropped: %v", cause)
					}

					return
				}
				if c.Status() != StatusDisconnected || !errors.Is(cause, ErrConnectionTimeout) {
					t.Fatalf("after 20s: status %v, cause %v", c.Status(), cause)
				}
				if p.failWrites.Load() && !errors.Is(cause, io.ErrClosedPipe) {
					t.Fatalf("lost write error: %v", cause)
				}
			})
		})
	}
}

func simulateRecoveryPings(t *testing.T, p *recoveryConn, h *transport.PacketHandler, mode string) {
	t.Helper()
	for i := range 4 {
		p.failWrites.Store(mode == "write errors" || mode == "jitter" && i == 0)
		time.Sleep(transport.PingInterval)
		synctest.Wait()
		if !h.IsOpen() {
			if i < 3 {
				t.Fatalf("premature disconnect at ping %d", i+1)
			}

			return
		}
		switch mode {
		case "one-way", "write errors":
			p.deliver(h, transport.PacketTypePing, nil)
			p.deliver(h, transport.PacketTypePong, []byte{0xff, 0xff})
		case "welcome", "quiet", "jitter":
			if mode != "jitter" || i >= 2 {
				p.deliver(h, transport.PacketTypePong, p.ping)
			}
		case "delayed pong":
			if i == 2 {
				p.deliver(h, transport.PacketTypePong, []byte{0, 0})
			}
		}
	}
}

func TestDefaultHealthRequiresReplies(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, p, result := startRecovery(t)
		h := finishRecovery(t, c, true)
		err := <-result
		if err != nil {
			t.Fatal(err)
		}
		for range 12 {
			time.Sleep(transport.PingInterval)
			synctest.Wait()
			if !h.IsOpen() {
				t.Fatal("closed too early")
			}
			// Replay the first pong, even after newer probes go unanswered.
			p.deliver(h, transport.PacketTypePong, []byte{0, 0})
		}
		time.Sleep(6 * time.Second)
		synctest.Wait()
		if c.Status() != StatusDisconnected {
			t.Fatal("stale pong kept the session alive beyond one minute")
		}
	})
}

func TestConnectionTimeouts(t *testing.T) {
	for _, o := range []Option{WithConnectionTimeouts(10*time.Second, 0), WithConnectionTimeouts(0, -1)} {
		_, err := New(mustIdentity(t), unitTestServerAddr, "bot", o)
		if !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("invalid timeout: %v", err)
		}
	}
	c := mustNew(t, mustIdentity(t), "bot", WithConnectionTimeouts(0, 0))
	if c.responseTimeout != time.Minute || c.reconnectTimeout != 30*time.Second {
		t.Fatal("zero changed defaults")
	}
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		_, _, result := startRecovery(t, WithConnectionTimeouts(15*time.Second, 10*time.Second))
		err := <-result
		if !errors.Is(err, ErrConnectionTimeout) || time.Since(start) != 15*time.Second {
			t.Fatalf("silent Connect returned %v after %s", err, time.Since(start))
		}
	})
}

type recoveryResolver struct{ calls int }

func (r *recoveryResolver) Resolve(context.Context, string) ([]ResolvedAddr, error) {
	r.calls++

	return []ResolvedAddr{{Addr: fmt.Sprintf("127.0.0.1:%d", r.calls)}}, nil
}

func retryEveryTwoSeconds() Option {
	return WithReconnect(ReconnectOptions{Backoff: BackoffPolicy{
		InitialDelay: 2 * time.Second, MaxDelay: 2 * time.Second, Jitter: -1,
	}})
}

func TestRecoveryRetriesAndVoice(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := new(recoveryResolver)
		c, p, result := startRecovery(t, WithResolver(r),
			WithConnectionTimeouts(16*time.Second, 11*time.Second), retryEveryTwoSeconds())
		receiver := newReceiver(t, c, 2)
		var drops []DisconnectedEvent
		c.OnDisconnected(func(e DisconnectedEvent) { drops = append(drops, e) })
		old := finishRecovery(t, c, true)
		err := <-result
		if err != nil {
			t.Fatal(err)
		}
		close(p.buf)
		synctest.Wait()
		if c.Status() != StatusDisconnected || len(drops) != 1 ||
			!errors.Is(drops[0].Err, io.EOF) || !drops[0].WillReconnect {
			t.Fatalf("unexpected read failure outcome: %v %+v", c.Status(), drops)
		}
		for attempt := 1; attempt <= 3; attempt++ {
			time.Sleep(2 * time.Second)
			synctest.Wait()
			if c.Status() != StatusConnecting || p.remote.Load().Port != attempt+1 {
				t.Fatalf("retry %d: %v, destination %v", attempt, c.Status(), p.remote.Load())
			}
			if attempt == 3 {
				break
			}
			time.Sleep(11 * time.Second)
			synctest.Wait()
			if len(drops) != attempt+1 ||
				!errors.Is(drops[attempt].Err, context.DeadlineExceeded) || !drops[attempt].WillReconnect {
				t.Fatalf("retry %d did not time out: %+v", attempt, drops)
			}
		}
		h := finishRecovery(t, c, true)
		old.OnClosed(io.EOF)
		old.OnPacket(serverVoice(1, 42, 4, false, []byte{1}))
		p.deliver(h, transport.PacketTypeVoice, serverVoice(2, 42, 4, false, []byte{2}).Data)
		var packet VoicePacket
		if !receiver.TryRead(&packet) || packet.Session != 2 || packet.Session != c.Session() ||
			len(packet.Data) != 1 || packet.Data[0] != 2 {
			t.Fatalf("voice after recovery: %+v", packet)
		}
		err = c.SendVoice([]byte{3}, 4, VoiceOptions{})
		if err != nil || p.voices != 1 {
			t.Fatalf("SendVoice: %v, writes %d", err, p.voices)
		}
	})
}

func TestRecoveryStops(t *testing.T) {
	for _, mode := range []string{"backoff", "handshake", "password"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := new(recoveryResolver)
				c, p, result := startRecovery(t, WithResolver(r), retryEveryTwoSeconds())
				finishRecovery(t, c, true)
				err := <-result
				if err != nil {
					t.Fatal(err)
				}
				close(p.buf)
				synctest.Wait()
				if mode != "backoff" {
					time.Sleep(2 * time.Second)
					synctest.Wait()
					if c.Status() != StatusConnecting {
						t.Fatal("no retry")
					}
				}
				remote := p.remote.Load()
				if mode == "password" {
					c.handleCommand(c.currentHandler(), "error id=1028 msg=invalid")
				} else {
					err = c.Disconnect(t.Context())
					if err != nil {
						t.Fatal(err)
					}
				}
				time.Sleep(time.Minute)
				synctest.Wait()
				if p.remote.Load() != remote || c.Status() != StatusDisconnected || c.reconnecting {
					t.Fatalf("retry loop still active: %v", p.remote.Load())
				}
			})
		})
	}
}

func TestFinalRemovalBeforeReadError(t *testing.T) {
	for _, reason := range []teamspeak.Reason{
		teamspeak.ReasonKickServer, teamspeak.ReasonKickServerBan, teamspeak.ReasonServerStop,
	} {
		t.Run(reason.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c, p, result := startRecovery(t, retryEveryTwoSeconds())
				h := finishRecovery(t, c, true)
				err := <-result
				if err != nil {
					t.Fatal(err)
				}
				var drops []DisconnectedEvent
				c.OnDisconnected(func(e DisconnectedEvent) { drops = append(drops, e) })
				header := []byte{0, 0, byte(transport.PacketTypeCommand) | byte(transport.PacketFlagNewProtocol)}
				key, nonce := h.TsCrypt.GetKeyNonce(true, 0, 0, byte(transport.PacketTypeCommand), false)
				eax, err := crypto.NewEAX(key)
				if err != nil {
					t.Fatal(err)
				}
				line := fmt.Sprintf("notifyclientleftview clid=9 reasonid=%d", reason)
				body, tag, err := eax.Encrypt(nonce, header, []byte(line))
				if err != nil {
					t.Fatal(err)
				}
				p.buf <- append(append(tag, header...), body...)
				close(p.buf)
				synctest.Wait()
				if len(drops) != 1 {
					t.Fatalf("drops: %+v", drops)
				}
				removed, ok := errors.AsType[*RemovedError](drops[0].Err)
				if !ok || removed.Reason != reason || drops[0].WillReconnect != (reason == teamspeak.ReasonServerStop) {
					t.Fatalf("drop: %+v", drops[0])
				}
			})
		})
	}
}

func TestRecoveryStaleOpenCannotInterruptNewReader(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := &recoveryConn{}
		release := make(chan struct{})
		first := true
		c := mustNew(t, mustIdentity(t), "bot", WithPacketConn(p), WithResolver(fixedResolver(unitTestServerAddr)),
			WithTrace(&Trace{ConnectStart: func(ConnectStartInfo) {
				if first {
					first = false
					<-release
				}
			}}))
		defer func() { _ = c.Disconnect(t.Context()) }()
		done := make(chan error, 1)
		go func() { done <- c.Connect(t.Context()) }()
		synctest.Wait()
		err := c.Disconnect(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		go func() { done <- c.Connect(t.Context()) }()
		synctest.Wait()
		h := finishRecovery(t, c, true)
		err = <-done
		if err != nil {
			t.Fatal(err)
		}
		active := p.testConn
		close(release)
		err = <-done
		if err == nil {
			t.Fatal("stale attempt succeeded")
		}
		synctest.Wait()
		if active != p.testConn || !h.IsOpen() {
			_ = active.Close()
			t.Fatal("stale attempt reset the new reader's deadline")
		}
	})
}

func TestRecoveryDialsResolvedUDPAddress(t *testing.T) {
	server, err := (&net.ListenConfig{}).ListenPacket(t.Context(), "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = server.Close() }()
	c := newTestClient(t, WithResolver(fixedResolver(server.LocalAddr().String())))
	defer func() { _ = c.Disconnect(t.Context()) }()
	withFastReconnect(c, nil)
	err = c.currentHandler().Close()
	if err != nil {
		t.Fatal(err)
	}
	err = server.SetReadDeadline(time.Now().Add(2 * time.Second))
	if err != nil {
		t.Fatal(err)
	}
	var buf [512]byte
	n, _, err := server.ReadFrom(buf[:])
	if err != nil || n < 13 || transport.PacketType(buf[12]&0xf) != transport.PacketTypeInit1 {
		t.Fatalf("expected a new Init1 at the resolved UDP socket, got %d bytes, %v", n, err)
	}
}

type blockedInitConn struct {
	*recoveryConn

	entered chan struct{}
	release chan struct{}
}

func (p *blockedInitConn) WriteTo([]byte, net.Addr) (int, error) {
	select {
	case p.entered <- struct{}{}:
	default:
	}
	<-p.release

	return 0, io.ErrClosedPipe
}

func TestRecoveryCancelledDuringFirstWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := &blockedInitConn{recoveryConn: &recoveryConn{}, entered: make(chan struct{}, 1), release: make(chan struct{})}
		defer close(p.release)
		c := mustNew(t, mustIdentity(t), "bot", WithResolver(fixedResolver(unitTestServerAddr)), WithPacketConn(p))
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		result := make(chan error, 1)
		go func() { result <- c.Connect(ctx) }()
		<-p.entered
		cancel()
		synctest.Wait()
		select {
		case err := <-result:
			if !errors.Is(err, context.Canceled) || c.Status() != StatusDisconnected {
				t.Fatalf("cancelled Connect: %v, %v", err, c.Status())
			}
		default:
			t.Fatal("Connect still waiting for the first WriteTo after cancellation")
		}
	})
}
