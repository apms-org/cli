package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	src "github.com/aaravmaloo/apm/src"
)

// A file browser in the terminal for 'pm vault add' when no system dialog
// can be shown. Arrows move, Enter opens a folder or picks a file, Space
// marks several files, Backspace goes up, . shows hidden files, Esc cancels.

type pickerEntry struct {
	name  string
	dir   bool
	media bool
	size  int64
}

type filePickerModel struct {
	dir       string
	entries   []pickerEntry
	cursor    int
	offset    int
	height    int
	hidden    bool
	marked    map[string]bool
	err       string
	picked    []string
	cancelled bool
}

var (
	pickerTitleStyle  = noteEditorTitleStyle
	pickerDirStyle    = lipgloss.NewStyle().Bold(true).Foreground(noteEditorAccent)
	pickerMutedStyle  = noteEditorMetaStyle
	pickerMarkStyle   = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.AdaptiveColor{Light: "28", Dark: "78"})
	pickerCursorStyle = lipgloss.NewStyle().Reverse(true)
)

func newFilePicker(dir string) filePickerModel {
	m := filePickerModel{dir: dir, height: 20, marked: map[string]bool{}}
	m.load()
	return m
}

func (m *filePickerModel) load() {
	m.entries, m.cursor, m.offset, m.err = nil, 0, 0, ""
	list, err := os.ReadDir(m.dir)
	if err != nil {
		m.err = err.Error()
	}
	for _, e := range list {
		if !m.hidden && strings.HasPrefix(e.Name(), ".") {
			continue
		}
		pe := pickerEntry{name: e.Name(), dir: e.IsDir()}
		if info, err := os.Stat(filepath.Join(m.dir, e.Name())); err == nil {
			pe.dir, pe.size = info.IsDir(), info.Size()
		}
		if !pe.dir {
			_, merr := src.MediaTypeFor(src.MimeForFileName(pe.name))
			pe.media = merr == nil
		}
		m.entries = append(m.entries, pe)
	}
	sort.SliceStable(m.entries, func(i, j int) bool {
		if m.entries[i].dir != m.entries[j].dir {
			return m.entries[i].dir
		}
		return strings.ToLower(m.entries[i].name) < strings.ToLower(m.entries[j].name)
	})
}

func (m filePickerModel) Init() tea.Cmd { return nil }

func (m filePickerModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.height = max(5, msg.Height-6)
	case tea.KeyMsg:
		switch msg.String() {
		case "ctrl+c", "esc", "q":
			m.cancelled = true
			return m, tea.Quit
		case "up", "k":
			if m.cursor > 0 {
				m.cursor--
			}
		case "down", "j":
			if m.cursor < len(m.entries)-1 {
				m.cursor++
			}
		case "backspace", "left", "h":
			m.dir = filepath.Dir(m.dir)
			m.load()
		case ".":
			m.hidden = !m.hidden
			m.load()
		case " ":
			if e, ok := m.current(); ok && !e.dir {
				p := filepath.Join(m.dir, e.name)
				m.marked[p] = !m.marked[p]
				if !m.marked[p] {
					delete(m.marked, p)
				}
				if m.cursor < len(m.entries)-1 {
					m.cursor++
				}
			}
		case "enter", "right", "l":
			e, ok := m.current()
			if !ok {
				break
			}
			if e.dir {
				m.dir = filepath.Join(m.dir, e.name)
				m.load()
				break
			}
			if msg.String() != "enter" {
				break
			}
			m.marked[filepath.Join(m.dir, e.name)] = true
			for p := range m.marked {
				m.picked = append(m.picked, p)
			}
			sort.Strings(m.picked)
			return m, tea.Quit
		}
	}
	if m.cursor < m.offset {
		m.offset = m.cursor
	}
	if m.cursor >= m.offset+m.height {
		m.offset = m.cursor - m.height + 1
	}
	return m, nil
}

func (m filePickerModel) current() (pickerEntry, bool) {
	if m.cursor < 0 || m.cursor >= len(m.entries) {
		return pickerEntry{}, false
	}
	return m.entries[m.cursor], true
}

func (m filePickerModel) View() string {
	var b strings.Builder
	b.WriteString(pickerTitleStyle.Render("Add to the APM Vault") + " " + pickerMutedStyle.Render(m.dir) + "\n\n")
	if m.err != "" {
		b.WriteString(noteEditorWarnStyle.Render(m.err) + "\n")
	}
	if len(m.entries) == 0 && m.err == "" {
		b.WriteString(pickerMutedStyle.Render("  (empty folder)") + "\n")
	}
	end := min(len(m.entries), m.offset+m.height)
	for i := m.offset; i < end; i++ {
		e := m.entries[i]
		mark := "  "
		if m.marked[filepath.Join(m.dir, e.name)] {
			mark = pickerMarkStyle.Render("✓ ")
		}
		var line string
		switch {
		case e.dir:
			line = pickerDirStyle.Render(e.name + "/")
		case e.media:
			line = e.name + "  " + pickerMutedStyle.Render(humanSize(int(e.size)))
		default:
			line = pickerMutedStyle.Render(e.name)
		}
		if i == m.cursor {
			line = pickerCursorStyle.Render(">") + " " + line
		} else {
			line = "  " + line
		}
		b.WriteString(mark + line + "\n")
	}
	hint := "↑/↓ move  enter open/pick  space mark  ⌫ up  . hidden  esc cancel"
	if n := len(m.marked); n > 0 {
		hint = fmt.Sprintf("%d marked · ", n) + hint
	}
	b.WriteString("\n" + pickerMutedStyle.Render(hint))
	return b.String()
}

// tuiPickFiles runs the terminal file browser from the current folder.
func tuiPickFiles() ([]string, error) {
	if !stdoutIsTerminal() {
		return nil, fmt.Errorf("give the files to add: pm vault add <path>...")
	}
	dir, err := os.Getwd()
	if err != nil {
		dir, _ = os.UserHomeDir()
	}
	final, err := tea.NewProgram(newFilePicker(dir), tea.WithAltScreen()).Run()
	if err != nil {
		return nil, err
	}
	m := final.(filePickerModel)
	if m.cancelled {
		return nil, nil
	}
	return m.picked, nil
}
