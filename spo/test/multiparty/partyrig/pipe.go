package partyrig

import (
	"context"
	"sync"

	"github.com/mochipool/workbench/spo/internal/app/multisig"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/ports/envelopeport"
)

// Pipe is an in-memory one-way transport that reports itself as Kind. It
// carries bytes and looks at nothing, like a transport. It is a sender and a
// receiver.
type Pipe struct {
	Kind envelopeport.TransportKind
	mu   sync.Mutex
	q    [][]byte
	// Down makes Send fail with envelopeport.ErrNoRoute: the peer is not connected.
	Down bool
	// Sent counts what was handed over.
	Sent int
	cond chan struct{}
}

// NewPipe makes a pipe of the kind.
func NewPipe(kind envelopeport.TransportKind) *Pipe {
	return &Pipe{Kind: kind, cond: make(chan struct{}, 1024)}
}

// Send implements envelopeport.EnvelopeSender.
func (p *Pipe) Send(_ context.Context, _ party.Fingerprint, env []byte) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.Down {
		return envelopeport.ErrNoRoute
	}
	p.q = append(p.q, append([]byte(nil), env...))
	p.Sent++
	p.cond <- struct{}{}
	return nil
}

// Receive implements envelopeport.EnvelopeReceiver.
func (p *Pipe) Receive(ctx context.Context) (envelopeport.Received, error) {
	select {
	case <-p.cond:
	case <-ctx.Done():
		return envelopeport.Received{}, ctx.Err()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	b := p.q[0]
	p.q = p.q[1:]
	return Received(b, p.Kind), nil
}

// Received labels bytes as a transport of the kind delivered them. The rig's
// pipes are transports; a test that hands an envelope straight to a Handle
// plays the transport too.
func Received(b []byte, kind envelopeport.TransportKind) envelopeport.Received {
	switch kind {
	case envelopeport.ViaFile:
		return envelopeport.FileReceived(b)
	case envelopeport.ViaNetwork:
		return envelopeport.NetworkReceived(b)
	}
	return envelopeport.Received{Envelope: b} // no kind stated: a network for the cold-key rule
}

// Take removes and returns everything queued.
func (p *Pipe) Take() [][]byte {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := p.q
	p.q = nil
	for range out {
		<-p.cond
	}
	return out
}

// Put adds an envelope as if it had been sent.
func (p *Pipe) Put(env []byte) { _ = p.Send(context.Background(), party.Fingerprint{}, env) }

// Transport is the pipe as the sending side of multisig.
// A pipe of no stated kind has the zero Transport, which no constructor
// makes with a sender.
func (p *Pipe) Transport() multisig.Transport {
	switch p.Kind {
	case envelopeport.ViaFile:
		return envelopeport.FileTransport(p)
	case envelopeport.ViaNetwork:
		return envelopeport.NetworkTransport(p)
	}
	return envelopeport.Transport{}
}
