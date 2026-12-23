package main

import "testing"

func TestRestoringAVersionSaysSo(t *testing.T) {
	syncTestEnv(t)
	s, _ := newSyncDesktop(t, t.TempDir())
	mustRPC(t, s, "vault.setup", map[string]any{"password": "Restore-Label-Pass-7!", "name": "R"})
	id := mustRPC(t, s, "item.add", map[string]any{"type": "password", "space": "default", "f": map[string]any{"account": "Hub", "username": "me", "password": "first"}}).(map[string]any)["item"].(map[string]any)["id"].(string)
	mustRPC(t, s, "item.update", map[string]any{"id": id, "f": map[string]any{"password": "second"}})
	mustRPC(t, s, "item.restoreVersion", map[string]any{"id": id, "index": 0})

	versions := s.versionsFor(id)
	if len(versions) != 2 || versions[0]["restored"] != true || versions[1]["restored"] != false {
		t.Fatalf("versions: %+v", versions)
	}
	if last := s.vault.History[len(s.vault.History)-1]; last.Action != "RESTORE" {
		t.Fatalf("last event: %s", last.Action)
	}
}
