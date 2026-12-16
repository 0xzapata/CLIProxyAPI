package gateway

import (
	"context"
	"strings"
	"sync"
	"time"

	coreusage "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
	log "github.com/sirupsen/logrus"
)

const (
	ledgerQueueSize  = 4096
	ledgerBatchSize  = 100
	ledgerBatchDelay = 50 * time.Millisecond
)

// SpendListener is told about every new ledger entry after it is stored.
// The limits controller uses it to move spend from "held" to "recorded".
type SpendListener interface {
	EntryRecorded(e *LedgerEntry)
}

// Ledger is a usage plugin that prices and stores records for gateway keys.
// Records are written by one goroutine in batches. When the queue is full the
// caller waits rather than dropping spend.
type Ledger struct {
	store   *Store
	queue   chan *LedgerEntry
	done    chan struct{}
	closeMu sync.RWMutex
	closed  bool

	listenerMu sync.RWMutex
	listeners  []SpendListener

	flushReq chan chan struct{}
}

// NewLedger starts the writer.
func NewLedger(store *Store) *Ledger {
	l := &Ledger{
		store:    store,
		queue:    make(chan *LedgerEntry, ledgerQueueSize),
		done:     make(chan struct{}),
		flushReq: make(chan chan struct{}),
	}
	go l.run()
	return l
}

// AddListener registers a SpendListener.
func (l *Ledger) AddListener(sl SpendListener) {
	l.listenerMu.Lock()
	l.listeners = append(l.listeners, sl)
	l.listenerMu.Unlock()
}

// HandleUsage implements coreusage.Plugin.
func (l *Ledger) HandleUsage(ctx context.Context, record coreusage.Record) {
	keyID := keyIDForRecord(ctx, record)
	if keyID == "" {
		return
	}
	e := l.entryFor(keyID, record)
	if p := principalFromContext(ctx); p != nil && p.Key.ID == keyID {
		e.hold = p.hold
	}
	l.closeMu.RLock()
	defer l.closeMu.RUnlock()
	if l.closed {
		log.Warnf("gateway: usage for key %s arrived after shutdown and was not recorded", keyID)
		return
	}
	l.queue <- e
}

// keyIDForRecord finds the gateway key a usage record belongs to.
func keyIDForRecord(ctx context.Context, record coreusage.Record) string {
	if p := principalFromContext(ctx); p != nil {
		return p.Key.ID
	}
	if strings.EqualFold(record.AccessProvider, AccessProviderType) && strings.HasPrefix(record.APIKey, principalPrefix) {
		return strings.TrimPrefix(record.APIKey, principalPrefix)
	}
	return ""
}

func (l *Ledger) entryFor(keyID string, r coreusage.Record) *LedgerEntry {
	tokens := TokensFromDetail(r.Detail)
	at := r.RequestedAt
	if at.IsZero() {
		at = time.Now()
	}
	e := &LedgerEntry{
		Time:      at.UTC(),
		RequestID: r.RequestID,
		TraceID:   r.TraceID,
		KeyID:     keyID,
		Model:     r.Model,
		Alias:     r.Alias,
		Provider:  r.Provider,
		AuthID:    r.AuthID,
		Stream:    r.Stream,
		Failed:    r.Failed,
		Status:    r.Fail.StatusCode,
		LatencyMS: r.Latency.Milliseconds(),
		Tokens:    tokens,
	}
	price, ok := l.lookupPrice(r)
	if ok {
		e.Cost = price.Cost(tokens)
		p := price
		e.Price = &p
	} else if tokens.Total() > 0 {
		e.Unpriced = true
	}
	return e
}

// lookupPrice tries the upstream model first and then the name the client
// asked for (the alias), so both "gpt-5" and a custom alias can be priced.
func (l *Ledger) lookupPrice(r coreusage.Record) (Price, bool) {
	if p, ok := l.store.Prices().Lookup(r.Model); ok {
		return p, true
	}
	if r.Alias != "" {
		return l.store.Prices().Lookup(r.Alias)
	}
	return Price{}, false
}

// Flush waits until everything queued so far is on disk.
func (l *Ledger) Flush() {
	l.closeMu.RLock()
	closed := l.closed
	l.closeMu.RUnlock()
	if closed {
		return
	}
	ack := make(chan struct{})
	select {
	case l.flushReq <- ack:
		<-ack
	case <-l.done:
	}
}

// Close stops accepting records, writes what is queued and stops the writer.
func (l *Ledger) Close() {
	l.closeMu.Lock()
	if l.closed {
		l.closeMu.Unlock()
		return
	}
	l.closed = true
	close(l.queue)
	l.closeMu.Unlock()
	<-l.done
}

func (l *Ledger) run() {
	defer close(l.done)
	batch := make([]*LedgerEntry, 0, ledgerBatchSize)
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	timerOn := false
	flush := func() {
		if len(batch) == 0 {
			return
		}
		l.write(batch)
		batch = batch[:0]
	}
	for {
		select {
		case e, ok := <-l.queue:
			if !ok {
				flush()
				return
			}
			batch = append(batch, e)
			if len(batch) >= ledgerBatchSize {
				flush()
			} else if !timerOn {
				timer.Reset(ledgerBatchDelay)
				timerOn = true
			}
		case <-timer.C:
			timerOn = false
			flush()
		case ack := <-l.flushReq:
			// Drain whatever is already queued before acknowledging.
			for drained := false; !drained; {
				select {
				case e, ok := <-l.queue:
					if !ok {
						drained = true
						break
					}
					batch = append(batch, e)
				default:
					drained = true
				}
			}
			flush()
			close(ack)
		}
	}
}

func (l *Ledger) write(batch []*LedgerEntry) {
	// Retry a failed write a few times; disk errors are rare but spend should
	// not vanish because of a single hiccup.
	var err error
	for attempt := 0; attempt < 5; attempt++ {
		if _, err = l.store.WriteEntries(batch); err == nil {
			break
		}
		time.Sleep(time.Duration(attempt+1) * 100 * time.Millisecond)
	}
	if err != nil {
		log.Errorf("gateway: failed to record %d usage entries: %v", len(batch), err)
		for _, e := range batch {
			e.notStored = true
		}
	}
	l.listenerMu.RLock()
	listeners := append([]SpendListener(nil), l.listeners...)
	l.listenerMu.RUnlock()
	for _, e := range batch {
		for _, sl := range listeners {
			sl.EntryRecorded(e)
		}
	}
}
