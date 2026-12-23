package apm

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
	"time"
)

// Media API (PROTOCOL.md, "Media"). The server stores opaque chunk objects
// and hands out presigned URLs; chunks go up and down without the JWT.

const (
	mediaUploadWorkers     = 3
	mediaDownloadWorkers   = 4
	mediaURLPrefetchWindow = 32
	mediaURLSafetyMargin   = 30 * time.Second
	mediaURLDefaultTTL     = 5 * time.Minute
)

// MediaURL is one presigned chunk URL.
type MediaURL struct {
	Index  int    `json:"index"`
	Method string `json:"method"`
	URL    string `json:"url"`
	Size   int64  `json:"size"`
}

// CreateMediaResponse is POST /v1/media.
type CreateMediaResponse struct {
	ID        string     `json:"id"`
	Uploads   []MediaURL `json:"uploads"`
	ExpiresAt apiTime    `json:"expiresAt"`
}

// MediaChunksResponse is GET /v1/media/{id}/chunks.
type MediaChunksResponse struct {
	ID        string     `json:"id"`
	Chunks    []MediaURL `json:"chunks"`
	Total     int        `json:"total"`
	ExpiresAt apiTime    `json:"expiresAt"`
}

// MediaUsage is GET /v1/media/usage.
type MediaUsage struct {
	Used  int64 `json:"used"`
	Quota int64 `json:"quota"`
}

func (a *SyncAPI) CreateMedia(ctx context.Context, chunkSizes []int64) (CreateMediaResponse, error) {
	var r CreateMediaResponse
	err := a.call(ctx, http.MethodPost, "/v1/media", map[string]any{"chunkSizes": chunkSizes}, &r)
	return r, err
}

func (a *SyncAPI) CommitMedia(ctx context.Context, id string) error {
	return a.call(ctx, http.MethodPost, "/v1/media/"+url.PathEscape(id)+"/commit", map[string]any{}, nil)
}

func (a *SyncAPI) MediaChunks(ctx context.Context, id string, from, to int) (MediaChunksResponse, error) {
	var r MediaChunksResponse
	err := a.call(ctx, http.MethodGet, fmt.Sprintf("/v1/media/%s/chunks?from=%d&to=%d", url.PathEscape(id), from, to), nil, &r)
	return r, err
}

func (a *SyncAPI) DeleteMedia(ctx context.Context, id string) error {
	return a.call(ctx, http.MethodDelete, "/v1/media/"+url.PathEscape(id), nil, nil)
}

func (a *SyncAPI) MediaUsage(ctx context.Context) (MediaUsage, error) {
	var r MediaUsage
	err := a.call(ctx, http.MethodGet, "/v1/media/usage", nil, &r)
	return r, err
}

// transferChunk sends or fetches one chunk at a presigned URL.
func (a *SyncAPI) transferChunk(ctx context.Context, u MediaURL, body []byte) ([]byte, error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, u.Method, u.URL, rd)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.ContentLength = int64(len(body))
		req.Header.Set("Content-Type", "application/octet-stream")
	}
	resp, err := a.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, MediaChunkSize+mediaChunkExtra+1))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 {
		return nil, apiError(resp, data)
	}
	return data, nil
}

// mediaAPI is the API for the signed-in, approved account.
func (s *Syncer) mediaAPI() (*SyncAPI, error) {
	cfg, err := s.config()
	if err != nil {
		return nil, err
	}
	if !cfg.st.Approved() {
		return nil, ErrSyncPending
	}
	return s.api(cfg), nil
}

// uploadMedia creates an object, uploads chunk(i) for every chunk (in parallel
// when there are several) and commits it. A failed upload deletes the object
// to free its quota. chunk must be safe for concurrent calls.
func (s *Syncer) uploadMedia(ctx context.Context, sizes []int64, chunk func(i int) ([]byte, error), progress func(done, total int)) (string, error) {
	api, err := s.mediaAPI()
	if err != nil {
		return "", err
	}
	created, err := api.CreateMedia(ctx, sizes)
	if err != nil {
		return "", err
	}
	if len(created.Uploads) != len(sizes) {
		return "", fmt.Errorf("the server asked for %d chunks, not %d", len(created.Uploads), len(sizes))
	}
	for _, u := range created.Uploads {
		if u.Index < 0 || u.Index >= len(sizes) {
			return "", fmt.Errorf("the server sent an upload for chunk %d", u.Index)
		}
	}
	err = func() error {
		if progress != nil {
			progress(0, len(sizes))
		}
		if len(created.Uploads) == 1 {
			u := created.Uploads[0]
			data, err := chunk(u.Index)
			if err != nil {
				return err
			}
			if int64(len(data)) != sizes[u.Index] {
				return fmt.Errorf("chunk %d is %d bytes, not %d", u.Index, len(data), sizes[u.Index])
			}
			if _, err := api.transferChunk(ctx, u, data); err != nil {
				return err
			}
			return api.CommitMedia(ctx, created.ID)
		}

		uctx, cancel := context.WithCancel(ctx)
		defer cancel()
		jobs := make(chan MediaURL, len(created.Uploads))
		for _, u := range created.Uploads {
			jobs <- u
		}
		close(jobs)

		var done atomic.Int64
		var errOnce sync.Once
		var firstErr error
		setErr := func(e error) {
			errOnce.Do(func() {
				firstErr = e
				cancel()
			})
		}

		workers := min(mediaUploadWorkers, len(created.Uploads))
		var wg sync.WaitGroup
		wg.Add(workers)
		for w := 0; w < workers; w++ {
			go func() {
				defer wg.Done()
				for u := range jobs {
					if uctx.Err() != nil {
						return
					}
					data, err := chunk(u.Index)
					if err != nil {
						setErr(err)
						return
					}
					if int64(len(data)) != sizes[u.Index] {
						setErr(fmt.Errorf("chunk %d is %d bytes, not %d", u.Index, len(data), sizes[u.Index]))
						return
					}
					if _, err := api.transferChunk(uctx, u, data); err != nil {
						setErr(err)
						return
					}
					n := int(done.Add(1))
					if progress != nil && n < len(sizes) {
						progress(n, len(sizes))
					}
				}
			}()
		}
		wg.Wait()
		if firstErr != nil {
			return firstErr
		}
		return api.CommitMedia(ctx, created.ID)
	}()
	if err != nil {
		cctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		_ = api.DeleteMedia(cctx, created.ID)
		cancel()
		return "", err
	}
	if progress != nil {
		progress(len(sizes), len(sizes))
	}
	return created.ID, nil
}

// resolveMediaURLs returns presigned GET URLs for chunks from..to, using
// cached URLs in m when fresh and otherwise fetching a window of URLs in one
// API call.
func (s *Syncer) resolveMediaURLs(ctx context.Context, api *SyncAPI, m *MediaSession, id string, from, to, totalChunks int) ([]MediaURL, bool, error) {
	need := to - from + 1
	urls := make([]MediaURL, need)
	allCached := m != nil
	if m != nil {
		now := time.Now()
		for i := from; i <= to; i++ {
			if u, ok := m.cachedURL(id, i, now); ok {
				urls[i-from] = u
			} else {
				allCached = false
			}
		}
		if allCached {
			return urls, true, nil
		}
	}

	reqTo := to
	if totalChunks > 0 {
		win := from + mediaURLPrefetchWindow - 1
		if win > reqTo {
			reqTo = win
		}
		if reqTo >= totalChunks {
			reqTo = totalChunks - 1
		}
	}
	r, err := api.MediaChunks(ctx, id, from, reqTo)
	if err != nil {
		return nil, false, err
	}
	exp := r.ExpiresAt.Time
	if exp.IsZero() {
		exp = time.Now().Add(mediaURLDefaultTTL)
	}
	if m != nil {
		m.storeURLs(id, r.Chunks, exp)
	}
	got := make([]bool, need)
	for _, u := range r.Chunks {
		if u.Index >= from && u.Index <= to {
			urls[u.Index-from] = u
			got[u.Index-from] = true
		}
	}
	for _, ok := range got {
		if !ok {
			return nil, false, ErrMediaCorrupt
		}
	}
	return urls, false, nil
}

func isPresignExpired(err error) bool {
	var ae *APIError
	return errors.As(err, &ae) && (ae.Status == http.StatusForbidden || ae.Status == http.StatusBadRequest)
}

// fetchMediaChunks downloads the encrypted chunks from..to (inclusive), using
// cached presigned URLs and parallel HTTP requests.
func (s *Syncer) fetchMediaChunks(ctx context.Context, m *MediaSession, id string, from, to, totalChunks int) ([][]byte, error) {
	api, err := s.mediaAPI()
	if err != nil {
		return nil, err
	}
	for attempt := 0; attempt < 2; attempt++ {
		urls, fromCache, err := s.resolveMediaURLs(ctx, api, m, id, from, to, totalChunks)
		if err != nil {
			return nil, err
		}
		out, err := downloadChunks(ctx, api, urls)
		if err != nil {
			if fromCache && attempt == 0 && isPresignExpired(err) && m != nil {
				m.dropURLs(id)
				continue
			}
			return nil, err
		}
		return out, nil
	}
	return nil, ErrMediaCorrupt
}

func downloadChunks(ctx context.Context, api *SyncAPI, urls []MediaURL) ([][]byte, error) {
	out := make([][]byte, len(urls))
	if len(urls) == 1 {
		u := urls[0]
		data, err := api.transferChunk(ctx, u, nil)
		if err != nil {
			return nil, err
		}
		if u.Size > 0 && int64(len(data)) != u.Size {
			return nil, ErrMediaCorrupt
		}
		out[0] = data
		return out, nil
	}

	dctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type job struct {
		pos int
		u   MediaURL
	}
	jobs := make(chan job, len(urls))
	for i, u := range urls {
		jobs <- job{pos: i, u: u}
	}
	close(jobs)

	var errOnce sync.Once
	var firstErr error
	setErr := func(e error) {
		errOnce.Do(func() {
			firstErr = e
			cancel()
		})
	}

	workers := min(mediaDownloadWorkers, len(urls))
	var wg sync.WaitGroup
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		go func() {
			defer wg.Done()
			for j := range jobs {
				if dctx.Err() != nil {
					return
				}
				data, err := api.transferChunk(dctx, j.u, nil)
				if err != nil {
					setErr(err)
					return
				}
				if j.u.Size > 0 && int64(len(data)) != j.u.Size {
					setErr(ErrMediaCorrupt)
					return
				}
				out[j.pos] = data
			}
		}()
	}
	wg.Wait()
	if firstErr != nil {
		return nil, firstErr
	}
	return out, nil
}

func (s *Syncer) deleteRemoteMedia(ctx context.Context, id string) error {
	api, err := s.mediaAPI()
	if err != nil {
		return err
	}
	return api.DeleteMedia(ctx, id)
}

// MediaUsage is how much of the account's media quota is in use.
func (s *Syncer) MediaUsage(ctx context.Context) (MediaUsage, error) {
	api, err := s.mediaAPI()
	if err != nil {
		return MediaUsage{}, err
	}
	return api.MediaUsage(ctx)
}
