//go:build ios

package main

/*
#include <stdlib.h>
typedef void (*apm_line_fn)(const char *line, long len);
static void apm_send_line(apm_line_fn fn, const char *line, long len) { fn(line, len); }
*/
import "C"

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"unsafe"

	src "github.com/aaravmaloo/apm/src"
)

// iOS does not let an app start a child process, so the iOS app links pm as a
// static library and runs the desktop server on a goroutine. It speaks the
// same line-delimited JSON as pm desktop: the app writes requests with
// ApmEngineSend and gets every frame back through the callback, one line each.

var ios struct {
	mu   sync.Mutex
	in   *io.PipeWriter
	done chan struct{}
}

type lineWriter struct {
	mu  sync.Mutex
	fn  C.apm_line_fn
	buf []byte
}

func (w *lineWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.buf = append(w.buf, p...)
	for {
		i := bytes.IndexByte(w.buf, '\n')
		if i < 0 {
			return len(p), nil
		}
		w.send(w.buf[:i])
		w.buf = w.buf[i+1:]
	}
}

func (w *lineWriter) send(line []byte) {
	if len(line) == 0 {
		return
	}
	c := C.CBytes(line)
	C.apm_send_line(w.fn, (*C.char)(c), C.long(len(line)))
	C.free(c)
}

func (w *lineWriter) exitFrame(reason, message string) {
	frame, _ := json.Marshal(map[string]any{"event": "backend.exit", "data": map[string]any{"reason": reason, "message": message}})
	w.mu.Lock()
	w.send(frame)
	w.mu.Unlock()
}

// ApmEngineStart starts the server for the vault at vault. A server that is
// already running is stopped first. env is a JSON object of environment
// variables to set first: Go copies the environment when the library loads,
// so the app cannot set them with setenv. fn is called from Go threads.
//
//export ApmEngineStart
func ApmEngineStart(vault *C.char, env *C.char, fn C.apm_line_fn) C.int {
	ApmEngineStop()
	path := filepath.Clean(C.GoString(vault))
	if path == "" || path == "." {
		return 1
	}
	var vars map[string]string
	if err := json.Unmarshal([]byte(C.GoString(env)), &vars); err != nil {
		return 2
	}
	for k, v := range vars {
		_ = os.Setenv(k, v)
	}
	vaultPath = path
	src.SetStateVaultPath(vaultPath)

	r, wIn := io.Pipe()
	out := &lineWriter{fn: fn}
	done := make(chan struct{})
	ios.mu.Lock()
	ios.in = wIn
	ios.done = done
	ios.mu.Unlock()

	go func() {
		defer close(done)
		defer func() {
			if p := recover(); p != nil {
				fmt.Fprintf(os.Stderr, "desktop backend panicked: %v\n", p)
				out.exitFrame("crash", "The APM engine stopped.")
			}
		}()
		if err := runDesktopServer(out, r); err != nil {
			fmt.Fprintf(os.Stderr, "desktop backend stopped: %v\n", err)
			out.exitFrame("crash", "The APM engine stopped.")
		}
	}()
	return 0
}

// ApmEngineSend writes one request line. It returns nonzero when no server
// is running.
//
//export ApmEngineSend
func ApmEngineSend(line *C.char, n C.long) C.int {
	ios.mu.Lock()
	w := ios.in
	ios.mu.Unlock()
	if w == nil {
		return 1
	}
	b := C.GoBytes(unsafe.Pointer(line), C.int(n))
	if len(b) == 0 || b[len(b)-1] != '\n' {
		b = append(b, '\n')
	}
	if _, err := w.Write(b); err != nil {
		return 1
	}
	return 0
}

// ApmEngineStop closes the server's input, which locks the vault and flushes
// pending frames, and waits for it to finish.
//
//export ApmEngineStop
func ApmEngineStop() {
	ios.mu.Lock()
	w, done := ios.in, ios.done
	ios.in, ios.done = nil, nil
	ios.mu.Unlock()
	if w == nil {
		return
	}
	_ = w.Close()
	<-done
}
