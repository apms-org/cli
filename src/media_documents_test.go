package apm

import "testing"

func TestDocumentsMoveIntoTheVault(t *testing.T) {
	const master = "local master pw"
	v := &Vault{Documents: []DocumentEntry{
		{Name: "Lease", FileName: "lease.pdf", Content: []byte("%PDF-1.4 lease"), Tags: []string{"home"}, Expiry: "2030-01-01"},
		{Name: "Will", FileName: "will.pdf", Content: []byte("%PDF-1.4 will"), Password: "doc pw"},
	}}
	data, err := EncryptVault(v, master)
	if err != nil {
		t.Fatal(err)
	}
	id := v.Documents[0].ID
	out, err := DecryptVault(data, master, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Documents) != 0 || len(out.OtherFiles) != 2 || !out.NeedsRepair {
		t.Fatalf("documents: %d, files: %d", len(out.Documents), len(out.OtherFiles))
	}
	lease, will := out.OtherFiles[0], out.OtherFiles[1]
	if lease.ID != id || lease.Expiry != "2030-01-01" || len(lease.Tags) != 1 || string(lease.Content) != "%PDF-1.4 lease" {
		t.Fatalf("lease: %+v", lease)
	}
	if will.Lock == nil {
		t.Fatal("a document password should lock the file")
	}
	key, err := UnlockMediaKey(will.Lock, "doc pw")
	if err != nil {
		t.Fatal(err)
	}
	plain, err := DecryptMedia(key, will.Lock.FileRef, will.Content, will.Size)
	if err != nil || string(plain) != "%PDF-1.4 will" {
		t.Fatalf("will: %q, %v", plain, err)
	}
	if out.neededFormatRevision() != VaultFormatRevision {
		t.Fatal("an older pm must not drop the moved files")
	}
}
