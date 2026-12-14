package transport

import (
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestReadFailureDrainsLastCommandAndCloses(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, server := newTestHandler(t)
		defer h.Close()
		closed := make(chan error, 1)
		var last string
		h.OnPacket = func(p *Packet) { last = string(p.Data) }
		h.OnClosed = func(err error) { closed <- err }
		raw := buildDummyEncryptedS2CCommand(t, 0, byte(PacketTypeCommand)|byte(PacketFlagNewProtocol), []byte("last"))
		if _, err := server.Write(raw); err != nil {
			t.Fatal(err)
		}
		close(server.send)
		select {
		case err := <-closed:
			if !errors.Is(err, io.EOF) || last != "last" {
				t.Fatalf("closed with %v after %q", err, last)
			}
		case <-time.After(time.Second):
			t.Fatal("read EOF did not close the handler within a second")
		}
	})
}

type heldWriteConn struct {
	net.PacketConn
	entered chan struct{}
	release chan struct{}
	done    chan struct{}
}

func (c *heldWriteConn) ReadFrom([]byte) (int, net.Addr, error) {
	<-c.done
	return 0, nil, io.EOF
}

func (c *heldWriteConn) SetReadDeadline(t time.Time) error {
	if !t.IsZero() {
		close(c.done)
	}
	return nil
}

func (c *heldWriteConn) WriteTo(b []byte, _ net.Addr) (int, error) {
	if PacketType(b[typeByteOffset]&0xf) == PacketTypeVoice {
		close(c.entered)
		<-c.release
	}
	return len(b), nil
}

func TestRecoveryWaitsForInFlightWrites(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pc := &heldWriteConn{done: make(chan struct{}), entered: make(chan struct{}), release: make(chan struct{})}
		h := NewPacketHandler(newFuzzCrypt(t), nil)
		if err := h.StartPacketConn(pc, &net.UDPAddr{}); err != nil {
			t.Fatal(err)
		}
		go func() { _ = h.SendVoicePacket([]byte{1}, 4) }()
		<-pc.entered
		_ = h.Close()
		synctest.Wait()
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		err := h.WaitReaderStopped(ctx)
		close(pc.release)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("socket available with a write in flight: %v", err)
		}
		if err := h.WaitReaderStopped(t.Context()); err != nil {
			t.Fatal(err)
		}
	})
}

func TestReadFailureDuringOpenPreservesCause(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := NewPacketHandler(newFuzzCrypt(t), nil)
		h.OnOpen = func(string) { <-h.Done() }
		if err := h.Start(discardConn{}); !errors.Is(err, io.EOF) {
			t.Fatalf("Start = %v, want the reader's EOF", err)
		}
	})
}

func TestReadFailureOnUDPSocket(t *testing.T) {
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	conn, err := net.DialUDP("udp4", nil, server.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	h := NewPacketHandler(newFuzzCrypt(t), nil)
	defer h.Close()
	closed := make(chan error, 1)
	h.OnClosed = func(err error) { closed <- err }
	if err := h.Start(conn); err != nil {
		t.Fatal(err)
	}
	// Close the socket from outside the handler, not a deliberate h.Close.
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-closed:
		if !errors.Is(err, net.ErrClosed) || h.IsOpen() {
			t.Fatalf("read closure: %v, open: %v", err, h.IsOpen())
		}
	case <-time.After(time.Second):
		t.Fatal("reader failed to report the socket error")
	}
}

func TestRecoveryOnlyCountsPendingAcknowledgements(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, _ := newFuzzHandler(t, true)
		h.SetClientID(9)
		h.WelcomeComplete()
		time.Sleep(10 * time.Second)
		if err := h.SendPacket(byte(PacketTypeCommand), []byte("test"), 0); err != nil {
			t.Fatal(err)
		}
		sig := h.TsCrypt.FakeSignature()
		ack := buildS2CPacket(sig[:], 0, byte(PacketTypeAck)|byte(PacketFlagUnencrypted), []byte{0, 0})
		h.handleRawPacket(ack)
		time.Sleep(PacketTimeout - time.Second)
		h.checkResends()
		if !h.IsOpen() {
			t.Fatal("fresh acknowledgement did not extend the session")
		}
		h.handleRawPacket(ack)
		time.Sleep(2 * time.Second)
		h.checkResends()
		if h.IsOpen() {
			t.Fatal("duplicate acknowledgement extended the session")
		}
	})
}

type blockedConn struct {
	*packetPipe
	block        PacketType
	firstCommand atomic.Bool
	entered      chan struct{}
}

func (c *blockedConn) Write(b []byte) (int, error) {
	kind := PacketType(b[typeByteOffset] & 0xf)
	if kind == PacketTypeCommand && !c.firstCommand.Swap(true) {
		return c.packetPipe.Write(b)
	}
	if kind == c.block {
		select {
		case c.entered <- struct{}{}:
		default:
		}
		<-c.done
		return 0, io.ErrClosedPipe
	}
	return c.packetPipe.Write(b)
}

func TestBlockedWriteShutdown(t *testing.T) {
	for _, mode := range []string{"init", "resend", "read error during resend", "read error during ack"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				client, server := newTestPair()
				conn := &blockedConn{packetPipe: client, block: PacketTypeInit1, entered: make(chan struct{}, 1)}
				h := NewPacketHandler(newFuzzCrypt(t), nil)
				h.ResponseTimeout = 16 * time.Second
				defer h.Close()
				closed := make(chan error, 1)
				h.OnClosed = func(err error) { closed <- err }
				var last string
				h.OnPacket = func(p *Packet) { last = string(p.Data) }
				started := make(chan error, 1)
				if mode == "init" {
					go func() { started <- h.Start(conn) }()
				} else {
					conn.block = PacketTypeCommand
					if mode == "read error during ack" {
						conn.block = PacketTypeAck
					}
					if err := h.Start(conn); err != nil {
						t.Fatal(err)
					}
					h.ReceivedFinalInitAck()
					if mode == "read error during ack" {
						raw := buildDummyEncryptedS2CCommand(t, 0, byte(PacketTypeCommand)|byte(PacketFlagNewProtocol), []byte("last"))
						if _, err := server.Write(raw); err != nil {
							t.Fatal(err)
						}
					} else {
						if err := h.TsCrypt.SetSharedSecret(make([]byte, 10), make([]byte, 54), make([]byte, 64)); err != nil {
							t.Fatal(err)
						}
						h.SetClientID(9)
						h.WelcomeComplete()
						sendCommand(t, h, []byte("command"))
					}
				}
				<-conn.entered
				want := ErrTimedOut
				if mode == "read error during resend" || mode == "read error during ack" {
					close(server.send)
					want = io.EOF
				} else {
					time.Sleep(h.ResponseTimeout)
				}
				synctest.Wait()
				select {
				case err := <-closed:
					if !errors.Is(err, want) {
						t.Fatalf("OnClosed = %v, want %v", err, want)
					}
				default:
					t.Fatal("blocked write prevented shutdown")
				}
				if mode == "init" && !errors.Is(<-started, ErrTimedOut) {
					t.Fatal("Start lost timeout")
				}
				if mode == "read error during ack" && last != "last" {
					t.Fatal("lost final command")
				}
			})
		})
	}
}
