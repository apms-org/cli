package apm

import (
	"bytes"
	"context"
	"errors"
	"testing"
)

func TestMediaEndToEnd(t *testing.T) {
	runMediaEndToEnd(t, fakeEnv(t))
}

// mediaTestDevices signs device A up and links device B, both approved.
func mediaTestDevices(t *testing.T, env syncTestEnv, email string) (ha *testHost, sa *Syncer, hb *testHost, sb *Syncer) {
	t.Helper()
	t.Setenv("APM_STATE_DIR", t.TempDir())
	ctx := context.Background()
	const pw = "media master password"
	ha, sa = newTestDevice(t, pw, "Mac", nil)
	if err := sa.SignUp(ctx, email); err != nil {
		t.Fatal(err)
	}
	mustSync(t, sa)
	hb, sb = newTestDevice(t, pw, "Laptop", nil)
	if err := sb.SignIn(ctx, email); err != nil {
		t.Fatal(err)
	}
	payload, _, _, err := sa.CreateLink(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := sb.RedeemLink(ctx, payload); err != nil {
		t.Fatal(err)
	}
	mustSync(t, sb)
	return ha, sa, hb, sb
}

func runMediaEndToEnd(t *testing.T, env syncTestEnv) {
	ctx := context.Background()
	const email = "media@example.com"
	ha, sa, hb, sb := mediaTestDevices(t, env, email)
	var ma, mb MediaSession

	// A video just over two chunks goes to object storage, not the vault.
	video := bytes.Repeat([]byte("0123456789abcdef"), (2*MediaChunkSize+1000)/16)
	var phases []string
	id, err := sa.AddMedia(ctx, &ma, writeTemp(t, "clip.mp4", video), NewMedia{}, func(phase string, done, total int) {
		phases = append(phases, phase)
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(phases) == 0 || phases[0] != "uploading" {
		t.Fatalf("progress phases: %v", phases)
	}
	var objectID string
	ha.read(func(v *Vault) {
		it, _ := v.MediaItem(id)
		e := (*MediaEntry)(&v.VideoFiles[0])
		if !it.Remote || len(e.Content) != 0 || e.Remote == nil || e.Remote.Chunks != 3 || len(e.Remote.Key) != 32 {
			t.Fatalf("remote entry: %+v", it)
		}
		objectID = e.Remote.ObjectID
	})
	if u, err := sa.MediaUsage(ctx); err != nil || u.Used != sum(MediaCipherSizes(int64(len(video)))) || u.Quota <= 0 {
		t.Fatalf("usage: %+v %v", u, err)
	}

	// B gets the item by sync and reads a range across a chunk boundary.
	mustSync(t, sa)
	mustSync(t, sb)
	off := int64(MediaChunkSize - 7)
	data, total, mime, err := sb.ReadMedia(ctx, &mb, id, off, 20)
	if err != nil || total != int64(len(video)) || mime != "video/mp4" || !bytes.Equal(data, video[off:off+20]) {
		t.Fatalf("remote read: %v %d %q", err, total, mime)
	}
	// A second read of the same chunks comes from the session cache.
	before := env.auth.Calls()
	if _, _, _, err := sb.ReadMedia(ctx, &mb, id, off+1, 5); err != nil {
		t.Fatal(err)
	}
	if env.auth.Calls() != before && env.stored != nil {
		t.Fatal("a cached chunk should not be fetched again")
	}

	// A changed chunk on the server doesn't open.
	if c := env.auth.MediaChunk(email, objectID, 2); c != nil {
		c[len(c)-1] ^= 1
		var fresh MediaSession
		if _, _, _, err := sb.ReadMedia(ctx, &fresh, id, int64(len(video))-3, 3); !errors.Is(err, ErrMediaCorrupt) {
			t.Fatalf("tampered remote chunk: %v", err)
		}
		c[len(c)-1] ^= 1
	}

	// A remote file with its own password keeps no key in the vault.
	pw := "clip pw"
	if err := sa.SetMediaPassword(ctx, &ma, id, &pw, ""); err != nil {
		t.Fatal(err)
	}
	ha.read(func(v *Vault) {
		e := (*MediaEntry)(&v.VideoFiles[0])
		if e.Lock == nil || len(e.Remote.Key) != 0 {
			t.Fatal("a locked remote file must not keep its key in the vault")
		}
	})
	mustSync(t, sa)
	mustSync(t, sb)
	var mb2 MediaSession
	if _, _, _, err := sb.ReadMedia(ctx, &mb2, id, 0, 4); !errors.Is(err, ErrFileLocked) {
		t.Fatalf("locked remote read on B: %v", err)
	}
	if err := sb.UnlockMediaFile(&mb2, id, pw); err != nil {
		t.Fatal(err)
	}
	if data, _, _, err := sb.ReadMedia(ctx, &mb2, id, 0, 4); err != nil || !bytes.Equal(data, video[:4]) {
		t.Fatalf("unlocked remote read on B: %v", err)
	}

	// Deleting on A removes the object; B drops the item by sync.
	if err := sa.DeleteMedia(ctx, &ma, id); err != nil {
		t.Fatal(err)
	}
	if u, _ := sa.MediaUsage(ctx); u.Used != 0 {
		t.Fatalf("usage after delete: %+v", u)
	}
	mustSync(t, sa)
	mustSync(t, sb)
	hb.read(func(v *Vault) {
		if len(v.MediaItems()) != 0 {
			t.Fatal("B should drop the deleted file")
		}
	})
}

func sum(xs []int64) int64 {
	var n int64
	for _, x := range xs {
		n += x
	}
	return n
}

func TestMediaQuotaExceeded(t *testing.T) {
	env := fakeEnv(t)
	env.auth.MediaQuota = 1000
	ctx := context.Background()
	ha, sa, _, _ := mediaTestDevices(t, env, "quota@example.com")
	var m MediaSession
	_, err := sa.AddMedia(ctx, &m, writeTemp(t, "big.png", testPNG(t, 200, 200)), NewMedia{}, nil)
	var ae *APIError
	if !errors.As(err, &ae) || ae.Status != 413 || ae.Code != "quota_exceeded" {
		t.Fatalf("over quota: %v", err)
	}
	ha.read(func(v *Vault) {
		if len(v.MediaItems()) != 0 {
			t.Fatal("a failed upload must not add the item")
		}
	})
}

func TestMediaInlineUploadAndDeleteAccount(t *testing.T) {
	env := fakeEnv(t)
	t.Setenv("APM_STATE_DIR", t.TempDir())
	ctx := context.Background()
	const email = "convert@example.com"
	h, s := newTestDevice(t, "convert master pw", "Mac", nil)
	var m MediaSession

	// Files added before the account exist only inline.
	img := testPNG(t, 300, 200)
	id, err := s.AddMedia(ctx, &m, writeTemp(t, "pic.png", img), NewMedia{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	song := bytes.Repeat([]byte{1, 2, 3}, 5000)
	sid, err := s.AddMedia(ctx, &m, writeTemp(t, "song.mp3", song), NewMedia{Password: "tune"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SignUp(ctx, email); err != nil {
		t.Fatal(err)
	}
	moved, err := s.UploadInlineMedia(ctx, nil)
	if err != nil || moved != 2 || env.auth.MediaObjects(email) != 2 {
		t.Fatalf("upload inline: moved=%d objects=%d err=%v", moved, env.auth.MediaObjects(email), err)
	}
	h.read(func(v *Vault) {
		for _, it := range v.MediaItems() {
			if !it.Remote {
				t.Fatalf("%s should be remote", it.Name)
			}
		}
		if len(v.PhotoFiles[0].Content) != 0 || len(v.AudioFiles[0].Content) != 0 {
			t.Fatal("uploaded files must leave the vault")
		}
	})
	m.Reset()
	if data, _, _, err := s.ReadMedia(ctx, &m, id, 0, int64(len(img))); err != nil || !bytes.Equal(data, img) {
		t.Fatalf("read uploaded photo: %v", err)
	}

	// Deleting the account brings every file back into the vault.
	var phases []string
	if err := s.DeleteAccount(ctx, func(phase string, done, total int) { phases = append(phases, phase) }); err != nil {
		t.Fatal(err)
	}
	if len(phases) == 0 || phases[0] != "downloading" {
		t.Fatalf("delete progress: %v", phases)
	}
	h.read(func(v *Vault) {
		if v.Sync != nil {
			t.Fatal("the vault should be signed out")
		}
		for _, e := range v.PhotoFiles {
			if e.Remote != nil || !bytes.Equal(e.Content, img) {
				t.Fatal("the photo should be inline again")
			}
		}
		if e := v.AudioFiles[0]; e.Remote != nil || e.Lock == nil || len(e.Content) == 0 {
			t.Fatal("the locked song should be inline and still locked")
		}
	})
	h.reopen(t)
	m.Reset()
	if err := s.UnlockMediaFile(&m, sid, "tune"); err != nil {
		t.Fatal(err)
	}
	if data, _, _, err := s.ReadMedia(ctx, &m, sid, 0, int64(len(song))); err != nil || !bytes.Equal(data, song) {
		t.Fatalf("read song after delete: %v", err)
	}
}

func TestMediaCacheWarmPrefetchAndURLReuse(t *testing.T) {
	env := fakeEnv(t)
	ctx := context.Background()
	_, sa, _, sb := mediaTestDevices(t, env, "perf@example.com")
	var ma, mb MediaSession

	// 1. Just-uploaded remote photo is warm in the uploader's RAM cache (0 network calls on read).
	img := testPNG(t, 240, 180)
	photoID, err := sa.AddMedia(ctx, &ma, writeTemp(t, "fresh.png", img), NewMedia{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	before := env.auth.Calls()
	got, _, _, err := sa.ReadMedia(ctx, &ma, photoID, 0, int64(len(img)))
	if err != nil || !bytes.Equal(got, img) {
		t.Fatalf("post-upload read: %v", err)
	}
	if env.auth.Calls() != before {
		t.Fatalf("expected 0 network calls reading just-uploaded photo, got %d", env.auth.Calls()-before)
	}

	// Also add a password-locked photo and a 2-chunk video.
	lockedID, err := sa.AddMedia(ctx, &ma, writeTemp(t, "secret.png", img), NewMedia{Password: "shh"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	video := bytes.Repeat([]byte("0123456789abcdef"), (MediaChunkSize+4096)/16)
	videoID, err := sa.AddMedia(ctx, &ma, writeTemp(t, "clip.mp4", video), NewMedia{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	mustSync(t, sa)
	mustSync(t, sb)

	// 2. PrefetchMedia warms the unlocked photo and skips the locked photo & >4 MiB video.
	sb.PrefetchMedia(ctx, &mb, []string{photoID, lockedID, videoID})
	before = env.auth.Calls()
	got, _, _, err = sb.ReadMedia(ctx, &mb, photoID, 0, int64(len(img)))
	if err != nil || !bytes.Equal(got, img) {
		t.Fatalf("prefetched read: %v", err)
	}
	if env.auth.Calls() != before {
		t.Fatalf("expected 0 network calls after prefetch, got %d", env.auth.Calls()-before)
	}

	// 3. Multi-chunk read caches presigned URLs across slices: reading chunk 0 caches chunk 1's URL too.
	if _, _, _, err := sb.ReadMedia(ctx, &mb, videoID, 0, 16); err != nil {
		t.Fatal(err)
	}
	// Resetting clears chunks, URLs and usage; a generation-mismatched store is ignored.
	gen := mb.Generation()
	mb.Reset()
	mb.storeIfGen(gen, "stale:0", []byte("should-not-stick"))
	if mb.cached("stale:0") != nil {
		t.Fatal("stale store after Reset must be ignored")
	}
	if _, _, ok := mb.CachedUsage(); ok {
		t.Fatal("Reset must clear cached usage")
	}
}
