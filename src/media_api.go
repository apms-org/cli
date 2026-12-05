package apm

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

// Media API (PROTOCOL.md, "Media"). The server stores opaque chunk objects
// and hands out presigned URLs; chunks go up and down without the JWT.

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
	ID     string     `json:"id"`
	Chunks []MediaURL `json:"chunks"`
	Total  int        `json:"total"`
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

// uploadMedia creates an object, uploads chunk(i) for every chunk and
// commits it. A failed upload deletes the object to free its quota.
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
	err = func() error {
		for done, u := range created.Uploads {
			if progress != nil {
				progress(done, len(sizes))
			}
			if u.Index < 0 || u.Index >= len(sizes) {
				return fmt.Errorf("the server sent an upload for chunk %d", u.Index)
			}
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

// fetchMediaChunks downloads the encrypted chunks from..to (inclusive).
func (s *Syncer) fetchMediaChunks(ctx context.Context, id string, from, to int) ([][]byte, error) {
	api, err := s.mediaAPI()
	if err != nil {
		return nil, err
	}
	r, err := api.MediaChunks(ctx, id, from, to)
	if err != nil {
		return nil, err
	}
	out := make([][]byte, to-from+1)
	for _, u := range r.Chunks {
		if u.Index < from || u.Index > to {
			continue
		}
		data, err := api.transferChunk(ctx, u, nil)
		if err != nil {
			return nil, err
		}
		if u.Size > 0 && int64(len(data)) != u.Size {
			return nil, ErrMediaCorrupt
		}
		out[u.Index-from] = data
	}
	for _, c := range out {
		if c == nil {
			return nil, ErrMediaCorrupt
		}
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
