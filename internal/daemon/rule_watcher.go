//go:build !libcrust

package daemon

import (
	"path/filepath"
	"sync"
	"time"

	"github.com/BakeLens/crust/internal/pathutil"
	"github.com/BakeLens/crust/internal/rules"
	"github.com/fsnotify/fsnotify"
)

// ruleWatcher watches the rules directory for changes and triggers hot reload
type ruleWatcher struct {
	engine   *rules.Engine
	watcher  *fsnotify.Watcher
	stopChan chan struct{}
	wg       sync.WaitGroup

	// Debounce rapid file changes
	debounce     time.Duration
	pendingTimer *time.Timer
	timerMu      sync.Mutex
}

// watchRules starts hot reload for a daemon with a configured rules directory.
func watchRules(engine *rules.Engine) (*ruleWatcher, error) {
	fsWatcher, err := fsnotify.NewWatcher()
	if err != nil {
		return nil, err
	}
	w := &ruleWatcher{
		engine:   engine,
		watcher:  fsWatcher,
		stopChan: make(chan struct{}),
		debounce: 500 * time.Millisecond,
	}
	dir := engine.GetLoader().GetUserDir()
	if err := fsWatcher.Add(dir); err != nil {
		w.stop()
		return nil, err
	}
	w.wg.Go(w.run)
	log.Info("Watching rules directory: %s", dir)
	return w, nil
}

func (w *ruleWatcher) stop() {
	close(w.stopChan)
	w.wg.Wait()
	w.timerMu.Lock()
	if w.pendingTimer != nil {
		w.pendingTimer.Stop()
	}
	w.timerMu.Unlock()
	if err := w.watcher.Close(); err != nil {
		log.Warn("Failed to stop rule watcher: %v", err)
	}
}

func (w *ruleWatcher) run() {
	// Periodic integrity verification (defense-in-depth against tampering
	// that bypasses inotify, e.g. direct memory writes or disabled watcher)
	integrityTicker := time.NewTicker(5 * time.Minute)
	defer integrityTicker.Stop()

	for {
		select {
		case event, ok := <-w.watcher.Events:
			if !ok {
				return
			}
			w.handleEvent(event)

		case err, ok := <-w.watcher.Errors:
			if !ok {
				return
			}
			log.Warn("Watcher error: %v", err)

		case <-integrityTicker.C:
			if tampered := w.engine.GetLoader().VerifyIntegrity(); len(tampered) > 0 {
				log.Warn("SECURITY: rule file integrity check failed: %v", tampered)
			}

		case <-w.stopChan:
			return
		}
	}
}

func (w *ruleWatcher) handleEvent(event fsnotify.Event) {
	// Only care about YAML files
	if !pathutil.HasExtFold(event.Name, ".yaml") {
		return
	}

	// Only care about write, create, remove, rename
	if event.Op&(fsnotify.Write|fsnotify.Create|fsnotify.Remove|fsnotify.Rename) == 0 {
		return
	}

	log.Debug("Rule file changed: %s (%s)", filepath.Base(event.Name), event.Op)

	// Debounce: schedule reload after debounce period
	w.scheduleReload()
}

func (w *ruleWatcher) scheduleReload() {
	w.timerMu.Lock()
	defer w.timerMu.Unlock()

	// Cancel any pending reload
	if w.pendingTimer != nil {
		w.pendingTimer.Stop()
	}

	// Schedule new reload
	w.pendingTimer = time.AfterFunc(w.debounce, func() {
		w.doReload()
	})
}

func (w *ruleWatcher) doReload() {
	log.Info("Hot reloading user rules...")
	if err := w.engine.ReloadUserRules(); err != nil {
		log.Error("Failed to reload rules: %v", err)
	}
}
