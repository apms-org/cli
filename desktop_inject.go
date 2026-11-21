package main

import (
	"encoding/json"
	"strings"

	"github.com/aaravmaloo/apm/internal/inject"
)

var injectFieldByType = map[string]string{
	"password": "password", "totp": "secret", "token": "token", "note": "content", "apikey": "key", "ssh_key": "private_key",
	"wifi": "password", "recovery": "codes", "certificate": "private_key", "cloud": "secret_key", "docker": "token", "ssh_config": "private_key",
}

func hInjectPreview(s *desktopServer, p json.RawMessage) (any, error) {
	var in struct {
		IDs []string `json:"ids"`
	}
	if err := decodeParams(p, &in); err != nil {
		return nil, err
	}
	if err := s.requireUnlocked(); err != nil {
		return nil, err
	}
	env := []map[string]any{}
	unsupported := []string{}
	var names []string
	for _, id := range in.IDs {
		ref, ok := s.vault.FindItem(id)
		if !ok {
			continue
		}
		field, ok := injectFieldByType[ref.Spec.ID]
		if !ok {
			unsupported = append(unsupported, ref.Title)
			continue
		}
		f := s.vault.ItemRecordFields(ref)
		value := ""
		switch t := f[field].(type) {
		case []string:
			value = strings.Join(t, "\n")
		default:
			value = toStr(t)
		}
		names = append(names, ref.Title)
		env = append(env, map[string]any{"name": inject.ToEnvVarName(ref.Title), "entry": ref.Title, "type": ref.Spec.ID, "space": ref.Space, "value_masked": maskSecret(value)})
	}
	command := ""
	if len(names) > 0 {
		quoted := strings.Join(names, ",")
		command = "pm inject --inject \"" + strings.ReplaceAll(quoted, "\"", "\\\"") + "\""
	}
	return map[string]any{"env": env, "command": command, "unsupported": unsupported}, nil
}
