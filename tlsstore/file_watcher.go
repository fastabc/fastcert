package tlsstore

import (
	"context"
	"crypto/tls"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/fastabc/fastkit/fsx"
)

type fileFingerprint struct {
	certSize int64
	certMod  int64
	keySize  int64
	keyMod   int64
}

// FileWatcherOptions configures periodic PEM file hot-reloading into a Slot.
type FileWatcherOptions struct {
	CertPath string
	KeyPath  string
	Interval time.Duration // zero uses DefaultServingFileReloadInterval
	Roots    *fsx.Roots
	SlotOpts SlotOptions
	OnReload func(cert *tls.Certificate)
	OnError  func(err error)
}

// FileWatcher monitors a (cert, key) PEM file pair and atomically updates a Slot.
type FileWatcher struct {
	opts FileWatcherOptions
	slot *Slot

	mu     sync.Mutex
	fp     fileFingerprint
	cancel context.CancelFunc
	wg     sync.WaitGroup
	taken  bool
}

// NewFileWatcher eagerly loads and validates the initial certificate pair.
func NewFileWatcher(opts FileWatcherOptions) (*FileWatcher, error) {
	if opts.Interval <= 0 {
		opts.Interval = DefaultServingFileReloadInterval
	}
	cert, fp, err := loadPair(opts.CertPath, opts.KeyPath, opts.Roots)
	if err != nil {
		return nil, err
	}
	slot, err := NewSlot(cert, opts.SlotOpts)
	if err != nil {
		return nil, err
	}
	return &FileWatcher{
		opts: opts,
		slot: slot,
		fp:   fp,
	}, nil
}

// Slot returns the managed atomic Slot.
func (w *FileWatcher) Slot() *Slot {
	return w.slot
}

// Start begins periodic background polling until ctx is canceled or Stop/TakeManagedSlot is called.
func (w *FileWatcher) Start(ctx context.Context) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.taken || w.cancel != nil {
		return
	}
	loopCtx, cancel := context.WithCancel(ctx)
	w.cancel = cancel
	w.wg.Add(1)
	go func() {
		defer w.wg.Done()
		t := time.NewTicker(w.opts.Interval)
		defer t.Stop()
		for {
			select {
			case <-loopCtx.Done():
				return
			case <-t.C:
				w.reloadIfChanged()
			}
		}
	}()
}

// Stop terminates background polling and waits for exit.
func (w *FileWatcher) Stop() {
	w.mu.Lock()
	cancel := w.cancel
	w.cancel = nil
	w.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	w.wg.Wait()
}

// TakeManagedSlot permanently halts local file polling and hands ownership of the
// Slot to an external distributor (allowing SwapVerified + rollback without races).
func (w *FileWatcher) TakeManagedSlot() *Slot {
	w.mu.Lock()
	w.taken = true
	cancel := w.cancel
	w.cancel = nil
	w.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	w.wg.Wait()
	return w.slot
}

func (w *FileWatcher) reloadIfChanged() {
	w.mu.Lock()
	if w.taken {
		w.mu.Unlock()
		return
	}
	prev := w.fp
	w.mu.Unlock()

	fp, err := statPair(w.opts.CertPath, w.opts.KeyPath, w.opts.Roots)
	if err != nil {
		if w.opts.OnError != nil {
			w.opts.OnError(err)
		}
		return
	}
	if fp == prev {
		return
	}
	cert, fp2, err := loadPair(w.opts.CertPath, w.opts.KeyPath, w.opts.Roots)
	if err != nil {
		if w.opts.OnError != nil {
			w.opts.OnError(err)
		}
		return
	}
	if _, err := w.slot.SwapVerified(cert); err != nil {
		if w.opts.OnError != nil {
			w.opts.OnError(err)
		}
		return
	}
	w.mu.Lock()
	w.fp = fp2
	w.mu.Unlock()
	if w.opts.OnReload != nil {
		w.opts.OnReload(cert)
	}
}

func statPair(certPath, keyPath string, roots *fsx.Roots) (fileFingerprint, error) {
	if roots != nil {
		var err error
		if certPath, err = roots.Check(certPath); err != nil {
			return fileFingerprint{}, err
		}
		if keyPath, err = roots.Check(keyPath); err != nil {
			return fileFingerprint{}, err
		}
	}
	ci, err := os.Stat(certPath)
	if err != nil {
		return fileFingerprint{}, err
	}
	ki, err := os.Stat(keyPath)
	if err != nil {
		return fileFingerprint{}, err
	}
	return fileFingerprint{
		certSize: ci.Size(),
		certMod:  ci.ModTime().UnixNano(),
		keySize:  ki.Size(),
		keyMod:   ki.ModTime().UnixNano(),
	}, nil
}

func loadPair(certPath, keyPath string, roots *fsx.Roots) (*tls.Certificate, fileFingerprint, error) {
	if roots != nil {
		var err error
		if certPath, err = roots.Check(certPath); err != nil {
			return nil, fileFingerprint{}, err
		}
		if keyPath, err = roots.Check(keyPath); err != nil {
			return nil, fileFingerprint{}, err
		}
	}
	fp, err := statPair(certPath, keyPath, nil)
	if err != nil {
		return nil, fileFingerprint{}, err
	}
	certPEM, err := fsx.ReadFileWithin(filepath.Dir(certPath), filepath.Base(certPath), MaxCertificatePEMBytes)
	if err != nil {
		return nil, fileFingerprint{}, err
	}
	keyPEM, err := fsx.ReadFileWithin(filepath.Dir(keyPath), filepath.Base(keyPath), MaxPrivateKeyPEMBytes)
	if err != nil {
		return nil, fileFingerprint{}, err
	}
	defer clear(keyPEM)
	pair, err := ParseKeyPairStrict(certPEM, keyPEM)
	if err != nil {
		return nil, fileFingerprint{}, err
	}
	parsed, err := ensureLeaf(&pair)
	if err != nil {
		return nil, fileFingerprint{}, err
	}
	return parsed, fp, nil
}
