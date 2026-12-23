package apm

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// ItemField is one field of an item type as the apps show it: its label,
// how it is edited (Kind) and how it looks. Kind is one of text, password,
// secret, secretBlock, secretDate, totp, codes, note, multiline, url, list,
// email, phone, number, date, select, bool, tags, env, file, custom.
// secretDate is a YYYY-MM-DD date kept hidden like a secret until revealed.
type ItemField struct {
	Key         string   `json:"key"`
	Label       string   `json:"label"`
	Kind        string   `json:"kind"`
	Required    bool     `json:"required,omitempty"`
	Placeholder string   `json:"placeholder,omitempty"`
	Icon        string   `json:"icon,omitempty"`
	Mono        bool     `json:"mono,omitempty"`
	Options     []string `json:"options,omitempty"`
	Hint        string   `json:"hint,omitempty"`
	Accept      string   `json:"accept,omitempty"`
	// Section is the card a field sits in on the phone editors, such as
	// "Sign-in" or "Websites". Set by sectionFor unless a field names one.
	Section string `json:"section,omitempty"`
}

// ItemPresentation is everything an app needs to list, show and edit one
// item type. Icon is a design-system icon name. Primary is the field copied
// by "Copy" and filled by autofill; empty for media types.
type ItemPresentation struct {
	ID       string      `json:"id"`
	Label    string      `json:"label"`
	Plural   string      `json:"plural"`
	Icon     string      `json:"icon"`
	Group    string      `json:"group"`
	TitleKey string      `json:"titleKey"`
	Primary  string      `json:"primary"`
	Blurb    string      `json:"blurb"`
	Fields   []ItemField `json:"fields"`
}

// ItemGroup is a heading the type picker sorts types under.
type ItemGroup struct {
	ID    string `json:"id"`
	Label string `json:"label"`
}

var ItemGroups = []ItemGroup{
	{ID: "personal", Label: "Identity & personal"},
	{ID: "dev", Label: "Developer & infrastructure"},
	{ID: "finance", Label: "Finance & legal"},
	{ID: "media", Label: "Media & files"},
}

// ItemPresentations is the one registry of item types for the desktop app,
// the phone apps and the extension, in the order the type picker lists them.
var ItemPresentations = []ItemPresentation{
	{ID: "password", Label: "Login", Plural: "Logins", Icon: "globe", Group: "personal", TitleKey: "account", Primary: "password",
		Blurb: "A username and password for a website or app.",
		Fields: []ItemField{
			{Key: "account", Label: "Name", Kind: "text", Required: true, Placeholder: "GitHub"},
			{Key: "username", Label: "Username", Kind: "text", Placeholder: "you@example.com", Icon: "user"},
			{Key: "password", Label: "Password", Kind: "password", Required: true, Icon: "key-round"},
			{Key: "totp", Label: "Two-factor code", Kind: "totp", Placeholder: "Setup key or otpauth:// link", Icon: "timer", Hint: "The key or link the site shows when you turn on 2FA. Spaces are ignored."},
			{Key: "website", Label: "Website", Kind: "url", Placeholder: "github.com", Icon: "globe"},
			{Key: "urls", Label: "Other websites", Kind: "list", Placeholder: "Add a URL", Icon: "link-2"},
			{Key: "notes", Label: "Notes", Kind: "multiline", Icon: "file-text"},
			{Key: "fields", Label: "Custom fields", Kind: "custom", Icon: "list"},
		}},
	{ID: "totp", Label: "Authenticator", Plural: "Authenticator", Icon: "timer", Group: "personal", TitleKey: "account", Primary: "secret",
		Blurb: "A 6-digit two-factor code that changes every 30 seconds.",
		Fields: []ItemField{
			{Key: "account", Label: "Name", Kind: "text", Required: true, Placeholder: "GitHub"},
			{Key: "secret", Label: "Setup key", Kind: "totp", Required: true, Placeholder: "JBSW Y3DP EHPK 3PXP", Icon: "timer"},
			{Key: "domain", Label: "Website", Kind: "url", Placeholder: "github.com", Icon: "globe", Hint: "Links this code to a site for autofill."},
		}},
	{ID: "note", Label: "Secure note", Plural: "Secure notes", Icon: "sticky-note", Group: "personal", TitleKey: "name", Primary: "content",
		Blurb: "Private text: runbooks, answers, anything.",
		Fields: []ItemField{
			{Key: "name", Label: "Title", Kind: "text", Required: true, Placeholder: "Homelab runbook"},
			{Key: "content", Label: "Note", Kind: "note", Icon: "file-text"},
		}},
	{ID: "wifi", Label: "Wi-Fi network", Plural: "Wi-Fi", Icon: "wifi", Group: "personal", TitleKey: "ssid", Primary: "password",
		Blurb: "A network name and its password.",
		Fields: []ItemField{
			{Key: "ssid", Label: "Network name", Kind: "text", Required: true, Placeholder: "Home-5G"},
			{Key: "password", Label: "Password", Kind: "password", Required: true, Icon: "key-round"},
			{Key: "security_type", Label: "Security", Kind: "select", Icon: "shield-check", Options: []string{"WPA3 Personal", "WPA2 Personal", "WPA2 Enterprise", "WEP", "Open"}},
			{Key: "router_ip", Label: "Router address", Kind: "text", Placeholder: "192.168.1.1", Icon: "server", Mono: true},
		}},
	{ID: "govid", Label: "Government ID", Plural: "Government IDs", Icon: "id-card", Group: "personal", TitleKey: "name", Primary: "id_number",
		Blurb: "Passport, driver's license, voter or national ID.",
		Fields: []ItemField{
			{Key: "name", Label: "Name", Kind: "text", Required: true, Placeholder: "Passport"},
			{Key: "type", Label: "Document", Kind: "select", Icon: "id-card", Options: []string{"Passport", "Driver's License", "Voter ID", "National ID"}},
			{Key: "id_number", Label: "ID number", Kind: "secret", Required: true, Icon: "hash", Mono: true},
			{Key: "expiry", Label: "Expires", Kind: "date", Icon: "calendar"},
		}},
	{ID: "medical", Label: "Medical record", Plural: "Medical", Icon: "heart-pulse", Group: "personal", TitleKey: "label", Primary: "insurance_id",
		Blurb: "Insurance, prescriptions and allergies.",
		Fields: []ItemField{
			{Key: "label", Label: "Name", Kind: "text", Required: true, Placeholder: "Health insurance"},
			{Key: "insurance_id", Label: "Insurance ID", Kind: "text", Icon: "hash", Mono: true},
			{Key: "prescriptions", Label: "Prescriptions", Kind: "multiline", Icon: "pill"},
			{Key: "allergies", Label: "Allergies", Kind: "text", Icon: "circle-alert"},
		}},
	{ID: "travel", Label: "Travel", Plural: "Travel", Icon: "plane", Group: "personal", TitleKey: "label", Primary: "booking_code",
		Blurb: "Tickets, booking codes and loyalty numbers.",
		Fields: []ItemField{
			{Key: "label", Label: "Name", Kind: "text", Required: true, Placeholder: "Flight to Tokyo"},
			{Key: "ticket_number", Label: "Ticket number", Kind: "text", Icon: "ticket", Mono: true},
			{Key: "booking_code", Label: "Booking code", Kind: "secret", Icon: "hash", Mono: true},
			{Key: "loyalty_program", Label: "Loyalty program", Kind: "text", Icon: "award"},
		}},
	{ID: "contact", Label: "Contact", Plural: "Contacts", Icon: "contact", Group: "personal", TitleKey: "name", Primary: "phone",
		Blurb: "A person, with an emergency flag.",
		Fields: []ItemField{
			{Key: "name", Label: "Name", Kind: "text", Required: true, Placeholder: "Riya Shah"},
			{Key: "phone", Label: "Phone", Kind: "phone", Icon: "phone", Mono: true},
			{Key: "email", Label: "Email", Kind: "email", Icon: "at-sign"},
			{Key: "address", Label: "Address", Kind: "multiline", Icon: "map-pin"},
			{Key: "emergency", Label: "Emergency contact", Kind: "bool", Icon: "life-buoy"},
		}},
	{ID: "identity", Label: "Identity", Plural: "Identities", Icon: "user-round", Group: "personal", TitleKey: "name", Primary: "email",
		Blurb: "Your name, address and phone, for filling forms.",
		Fields: []ItemField{
			{Key: "name", Label: "Name", Kind: "text", Required: true, Placeholder: "Home"},
			{Key: "first_name", Label: "First name", Kind: "text", Icon: "user"},
			{Key: "middle_name", Label: "Middle name", Kind: "text", Icon: "user"},
			{Key: "last_name", Label: "Last name", Kind: "text", Icon: "user"},
			{Key: "email", Label: "Email", Kind: "email", Icon: "at-sign", Section: "Contact"},
			{Key: "phone", Label: "Phone", Kind: "phone", Icon: "phone", Mono: true, Section: "Contact"},
			{Key: "company", Label: "Company", Kind: "text", Icon: "building-2", Section: "Contact"},
			{Key: "job_title", Label: "Job title", Kind: "text", Icon: "building-2", Section: "Contact"},
			{Key: "address1", Label: "Address line 1", Kind: "text", Icon: "map-pin", Placeholder: "Street and number", Section: "Address"},
			{Key: "address2", Label: "Address line 2", Kind: "text", Icon: "map-pin", Placeholder: "Apartment, suite, floor", Section: "Address"},
			{Key: "city", Label: "City", Kind: "text", Icon: "map-pin", Section: "Address"},
			{Key: "state", Label: "State or region", Kind: "text", Icon: "map-pin", Section: "Address"},
			{Key: "postal_code", Label: "Postal code", Kind: "text", Icon: "hash", Mono: true, Section: "Address"},
			{Key: "country", Label: "Country", Kind: "text", Icon: "globe", Section: "Address"},
			{Key: "birth_date", Label: "Date of birth", Kind: "secretDate", Icon: "calendar", Placeholder: "YYYY-MM-DD"},
		}},
	{ID: "recovery", Label: "Recovery codes", Plural: "Recovery codes", Icon: "life-buoy", Group: "personal", TitleKey: "service", Primary: "codes",
		Blurb: "Backup codes for when you lose your second factor.",
		Fields: []ItemField{
			{Key: "service", Label: "Service", Kind: "text", Required: true, Placeholder: "GitHub"},
			{Key: "codes", Label: "Codes", Kind: "codes", Required: true, Icon: "list"},
		}},
	{ID: "apikey", Label: "API key", Plural: "API keys", Icon: "key-round", Group: "dev", TitleKey: "name", Primary: "key",
		Blurb: "A key for a service's API.",
		Fields: []ItemField{
			{Key: "name", Label: "Name", Kind: "text", Required: true, Placeholder: "Stripe live key"},
			{Key: "service", Label: "Service", Kind: "text", Placeholder: "Stripe", Icon: "server"},
			{Key: "key", Label: "Key", Kind: "secret", Required: true, Icon: "key-round", Mono: true},
		}},
	{ID: "token", Label: "Token", Plural: "Tokens", Icon: "ticket", Group: "dev", TitleKey: "name", Primary: "token",
		Blurb: "A bearer token, PAT or session token.",
		Fields: []ItemField{
			{Key: "name", Label: "Name", Kind: "text", Required: true, Placeholder: "GitHub PAT"},
			{Key: "token", Label: "Token", Kind: "secret", Required: true, Icon: "key-round", Mono: true},
			{Key: "type", Label: "Kind", Kind: "text", Placeholder: "Bearer, PAT", Icon: "tag"},
		}},
	{ID: "ssh_key", Label: "SSH key", Plural: "SSH keys", Icon: "key-square", Group: "dev", TitleKey: "name", Primary: "private_key",
		Blurb: "A private key for SSH and commit signing.",
		Fields: []ItemField{
			{Key: "name", Label: "Name", Kind: "text", Required: true, Placeholder: "homelab ed25519"},
			{Key: "private_key", Label: "Private key", Kind: "secretBlock", Required: true, Icon: "key-round"},
		}},
	{ID: "ssh_config", Label: "SSH host", Plural: "SSH hosts", Icon: "server", Group: "dev", TitleKey: "alias", Primary: "private_key",
		Blurb: "A host entry: alias, address, user, port and key.",
		Fields: []ItemField{
			{Key: "alias", Label: "Alias", Kind: "text", Required: true, Placeholder: "homelab", Mono: true},
			{Key: "host", Label: "Host", Kind: "text", Required: true, Placeholder: "10.0.0.12", Icon: "server", Mono: true},
			{Key: "user", Label: "User", Kind: "text", Placeholder: "root", Icon: "user", Mono: true},
			{Key: "port", Label: "Port", Kind: "number", Placeholder: "22", Icon: "hash", Mono: true},
			{Key: "key_path", Label: "Key path", Kind: "text", Placeholder: "~/.ssh/id_ed25519", Icon: "file-key", Mono: true},
			{Key: "private_key", Label: "Private key", Kind: "secretBlock", Icon: "key-round"},
			{Key: "fingerprint", Label: "Fingerprint", Kind: "text", Icon: "fingerprint", Mono: true},
		}},
	{ID: "cloud", Label: "Cloud credentials", Plural: "Cloud credentials", Icon: "cloud", Group: "dev", TitleKey: "label", Primary: "secret_key",
		Blurb: "Access keys for AWS, GCP, Azure and others.",
		Fields: []ItemField{
			{Key: "label", Label: "Name", Kind: "text", Required: true, Placeholder: "AWS root account"},
			{Key: "access_key", Label: "Access key", Kind: "secret", Icon: "key", Mono: true},
			{Key: "secret_key", Label: "Secret key", Kind: "secret", Icon: "key-round", Mono: true},
			{Key: "region", Label: "Region", Kind: "text", Placeholder: "ap-south-1", Icon: "map-pin", Mono: true},
			{Key: "account_id", Label: "Account ID", Kind: "text", Icon: "hash", Mono: true},
			{Key: "role", Label: "Role", Kind: "text", Icon: "user"},
			{Key: "expiration", Label: "Expires", Kind: "date", Icon: "calendar"},
		}},
	{ID: "k8s", Label: "Kubernetes", Plural: "Kubernetes", Icon: "ship-wheel", Group: "dev", TitleKey: "name", Primary: "cluster_url",
		Blurb: "A cluster endpoint and namespace.",
		Fields: []ItemField{
			{Key: "name", Label: "Name", Kind: "text", Required: true, Placeholder: "prod-cluster"},
			{Key: "cluster_url", Label: "Cluster URL", Kind: "text", Placeholder: "https://10.0.4.2:6443", Icon: "globe", Mono: true},
			{Key: "namespace", Label: "Namespace", Kind: "text", Placeholder: "default", Icon: "layers", Mono: true},
			{Key: "expiration", Label: "Expires", Kind: "date", Icon: "calendar"},
		}},
	{ID: "docker", Label: "Docker registry", Plural: "Docker registries", Icon: "container", Group: "dev", TitleKey: "name", Primary: "token",
		Blurb: "Registry login for pulling and pushing images.",
		Fields: []ItemField{
			{Key: "name", Label: "Name", Kind: "text", Required: true, Placeholder: "Docker Hub"},
			{Key: "registry_url", Label: "Registry", Kind: "text", Placeholder: "registry-1.docker.io", Icon: "globe", Mono: true},
			{Key: "username", Label: "Username", Kind: "text", Icon: "user"},
			{Key: "token", Label: "Token", Kind: "secret", Icon: "key-round", Mono: true},
		}},
	{ID: "cicd", Label: "CI/CD secret", Plural: "CI/CD secrets", Icon: "workflow", Group: "dev", TitleKey: "name", Primary: "webhook",
		Blurb: "Deploy webhooks and environment variables.",
		Fields: []ItemField{
			{Key: "name", Label: "Name", Kind: "text", Required: true, Placeholder: "Deploy hook"},
			{Key: "webhook", Label: "Webhook", Kind: "secret", Icon: "webhook", Mono: true},
			{Key: "env_vars", Label: "Environment variables", Kind: "env", Icon: "terminal", Hint: "One per line, or comma separated: KEY=value"},
		}},
	{ID: "certificate", Label: "Certificate", Plural: "Certificates", Icon: "file-key", Group: "dev", TitleKey: "label", Primary: "private_key",
		Blurb: "A TLS certificate and its private key.",
		Fields: []ItemField{
			{Key: "label", Label: "Name", Kind: "text", Required: true, Placeholder: "api.example.com"},
			{Key: "issuer", Label: "Issuer", Kind: "text", Icon: "badge-check"},
			{Key: "expiry", Label: "Expires", Kind: "date", Icon: "calendar"},
			{Key: "cert_data", Label: "Certificate", Kind: "secretBlock", Icon: "file-text"},
			{Key: "private_key", Label: "Private key", Kind: "secretBlock", Icon: "key-round"},
		}},
	{ID: "banking", Label: "Card or account", Plural: "Banking", Icon: "credit-card", Group: "finance", TitleKey: "label", Primary: "details",
		Blurb: "A card, IBAN or SWIFT account.",
		Fields: []ItemField{
			{Key: "label", Label: "Name", Kind: "text", Required: true, Placeholder: "Travel card"},
			{Key: "type", Label: "Kind", Kind: "select", Icon: "landmark", Options: []string{"Card", "IBAN", "SWIFT"}},
			{Key: "details", Label: "Number", Kind: "secret", Required: true, Icon: "credit-card", Mono: true},
			{Key: "cvv", Label: "CVV", Kind: "secret", Icon: "key-round", Mono: true},
			{Key: "expiry", Label: "Expires", Kind: "text", Placeholder: "MM/YY", Icon: "calendar", Mono: true},
		}},
	{ID: "license", Label: "Software license", Plural: "Licenses", Icon: "award", Group: "finance", TitleKey: "product_name", Primary: "serial_key",
		Blurb: "Serial keys and activation details.",
		Fields: []ItemField{
			{Key: "product_name", Label: "Product", Kind: "text", Required: true, Placeholder: "Sketch"},
			{Key: "serial_key", Label: "Serial key", Kind: "secret", Required: true, Icon: "key-round", Mono: true},
			{Key: "activation_info", Label: "Activation", Kind: "text", Icon: "info"},
			{Key: "expiration", Label: "Expires", Kind: "date", Icon: "calendar"},
		}},
	{ID: "legal", Label: "Legal contract", Plural: "Legal", Icon: "scale", Group: "finance", TitleKey: "name", Primary: "summary",
		Blurb: "Contracts, their parties and signing dates.",
		Fields: []ItemField{
			{Key: "name", Label: "Name", Kind: "text", Required: true, Placeholder: "Apartment lease"},
			{Key: "summary", Label: "Summary", Kind: "multiline", Icon: "file-text"},
			{Key: "parties_involved", Label: "Parties", Kind: "text", Icon: "users"},
			{Key: "signed_date", Label: "Signed", Kind: "date", Icon: "calendar"},
		}},
	{ID: "document", Label: "Document", Plural: "Documents", Icon: "file-lock-2", Group: "media", TitleKey: "name", Primary: "password",
		Blurb: "A file sealed with its own password.",
		Fields: []ItemField{
			{Key: "name", Label: "Name", Kind: "text", Required: true, Placeholder: "Lease agreement"},
			{Key: "file", Label: "File", Kind: "file", Required: true, Accept: "*"},
			{Key: "password", Label: "Document password", Kind: "password", Icon: "key-round", Hint: "Needed to open the file, in addition to your vault."},
			{Key: "tags", Label: "Tags", Kind: "tags", Icon: "tag"},
			{Key: "expiry", Label: "Expires", Kind: "date", Icon: "calendar"},
		}},
	{ID: "photo", Label: "Photo", Plural: "Photos", Icon: "image", Group: "media", TitleKey: "name", Primary: "",
		Blurb: "An image stored inside the vault.",
		Fields: []ItemField{
			{Key: "name", Label: "Name", Kind: "text", Required: true, Placeholder: "Passport scan"},
			{Key: "file", Label: "Image", Kind: "file", Required: true, Accept: "image/*"},
		}},
	{ID: "audio", Label: "Audio", Plural: "Audio", Icon: "music", Group: "media", TitleKey: "name", Primary: "",
		Blurb: "A voice memo or recording.",
		Fields: []ItemField{
			{Key: "name", Label: "Name", Kind: "text", Required: true, Placeholder: "Seed phrase memo"},
			{Key: "file", Label: "Audio file", Kind: "file", Required: true, Accept: "audio/*"},
		}},
	{ID: "video", Label: "Video", Plural: "Video", Icon: "video", Group: "media", TitleKey: "name", Primary: "",
		Blurb: "A video stored inside the vault.",
		Fields: []ItemField{
			{Key: "name", Label: "Name", Kind: "text", Required: true, Placeholder: "Safe combination"},
			{Key: "file", Label: "Video file", Kind: "file", Required: true, Accept: "video/*"},
		}},
	{ID: "file", Label: "File", Plural: "Files", Icon: "file", Group: "media", TitleKey: "name", Primary: "",
		Blurb: "Any other file: a PDF, an archive, a binary.",
		Fields: []ItemField{
			{Key: "name", Label: "Name", Kind: "text", Required: true, Placeholder: "Tax return"},
			{Key: "file", Label: "File", Kind: "file", Required: true},
		}},
}

var presentationByID = func() map[string]ItemPresentation {
	m := make(map[string]ItemPresentation, len(ItemPresentations))
	for _, p := range ItemPresentations {
		m[p.ID] = p
	}
	return m
}()

// PresentationFor returns the type's presentation, or Secure note's for an
// unknown type, as the desktop app does.
func PresentationFor(typeID string) ItemPresentation {
	if p, ok := presentationByID[typeID]; ok {
		return p
	}
	return presentationByID["note"]
}

// ItemTitle is the name an item is listed under: its title field, or the
// type's label when that is empty.
func ItemTitle(typeID string, fields map[string]any) string {
	p := PresentationFor(typeID)
	if s := fieldString(fields[p.TitleKey]); s != "" {
		return s
	}
	return p.Label
}

func fieldString(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case fmt.Stringer:
		return x.String()
	default:
		return fmt.Sprint(x)
	}
}

func joinNonEmpty(sep string, parts ...string) string {
	out := parts[:0:0]
	for _, p := range parts {
		if p != "" {
			out = append(out, p)
		}
	}
	return strings.Join(out, sep)
}

// firstSet is JavaScript's a || b: the first non-empty string, untrimmed.
func firstSet(parts ...string) string {
	for _, p := range parts {
		if p != "" {
			return p
		}
	}
	return ""
}

func listLen(v any) int {
	switch x := v.(type) {
	case []any:
		return len(x)
	case []string:
		return len(x)
	}
	return 0
}

// FormatBytes matches the desktop app: whole KB, one decimal for MB.
func FormatBytes(n float64) string {
	switch {
	case n < 1024:
		return fmt.Sprintf("%d B", int64(n))
	case n < 1048576:
		return fmt.Sprintf("%.0f KB", n/1024)
	default:
		return fmt.Sprintf("%.1f MB", n/1048576)
	}
}

func fileSubtitle(f map[string]any) string {
	file, ok := f["file"].(map[string]any)
	if !ok || file == nil {
		return ""
	}
	size := ""
	switch n := file["size"].(type) {
	case float64:
		size = FormatBytes(n)
	case int:
		size = FormatBytes(float64(n))
	case int64:
		size = FormatBytes(float64(n))
	}
	return fieldString(file["name"]) + " · " + size
}

var (
	ed25519Re = regexp.MustCompile(`(?i)ed25519|AAAAC3`)
	rsaRe     = regexp.MustCompile(`RSA`)
	envSplit  = regexp.MustCompile(`[\n,]`)
	spaceRe   = regexp.MustCompile(`\s`)
)

// ItemSubtitle is the second line under an item's name in lists.
func ItemSubtitle(typeID string, f map[string]any) string {
	s := func(k string) string { return fieldString(f[k]) }
	switch PresentationFor(typeID).ID {
	case "password":
		return firstSet(s("username"), s("website"))
	case "totp":
		return "6 digits · 30s"
	case "note":
		line := strings.SplitN(s("content"), "\n", 2)[0]
		if r := []rune(line); len(r) > 60 {
			line = string(r[:60])
		}
		return line
	case "wifi":
		return joinNonEmpty(" · ", s("ssid"), s("security_type"))
	case "govid":
		exp := ""
		if e := []rune(s("expiry")); len(e) > 0 {
			exp = "expires " + string(e[:min(4, len(e))])
		}
		return joinNonEmpty(" · ", s("type"), exp)
	case "medical":
		return s("insurance_id")
	case "travel":
		return firstSet(s("ticket_number"), s("loyalty_program"))
	case "contact":
		return firstSet(s("email"), s("phone"))
	case "identity":
		return joinNonEmpty(" · ", joinNonEmpty(" ", s("first_name"), s("last_name")), s("city"))
	case "recovery":
		n := listLen(f["codes"])
		return fmt.Sprintf("%d codes · %d unused", n, n-listLen(f["used"]))
	case "apikey":
		return s("service")
	case "token":
		return s("type")
	case "ssh_key":
		k := s("private_key")
		switch {
		case ed25519Re.MatchString(k):
			return "ed25519"
		case rsaRe.MatchString(k):
			return "RSA"
		}
		return "Private key"
	case "ssh_config":
		out := joinNonEmpty("@", s("user"), s("host"))
		if p := s("port"); p != "" && p != "22" {
			out += ":" + p
		}
		return out
	case "cloud":
		return firstSet(s("region"), s("account_id"))
	case "k8s":
		return joinNonEmpty(" · ", s("namespace"), s("cluster_url"))
	case "docker":
		if u := s("username"); u != "" {
			return u + " · " + s("registry_url")
		}
		return s("registry_url")
	case "cicd":
		n := 0
		for _, part := range envSplit.Split(s("env_vars"), -1) {
			if strings.Contains(part, "=") {
				n++
			}
		}
		if n > 0 {
			return fmt.Sprintf("%d variables", n)
		}
		return "Webhook"
	case "certificate":
		exp := ""
		if e := s("expiry"); e != "" {
			exp = "expires " + e
		}
		return joinNonEmpty(" · ", s("issuer"), exp)
	case "banking":
		d := spaceRe.ReplaceAllString(s("details"), "")
		kind := firstSet(s("type"), "Card")
		if d == "" {
			return kind
		}
		r := []rune(d)
		return kind + " ···· " + string(r[max(0, len(r)-4):])
	case "license":
		return s("activation_info")
	case "legal":
		return s("parties_involved")
	case "document", "photo", "audio", "video", "file":
		return fileSubtitle(f)
	}
	return ""
}

var (
	schemeRe = regexp.MustCompile(`(?i)^[a-z][a-z0-9+.-]*://`)
	ipv4Re   = regexp.MustCompile(`^\d+(\.\d+){3}$`)
)

// IconHost is the host a website logo is fetched for, or "" when the
// address is not a public web host (an IP, localhost, .local, another scheme).
func IconHost(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if !schemeRe.MatchString(s) {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") {
		return ""
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "" || strings.Contains(host, ":") {
		return ""
	}
	host = strings.TrimPrefix(host, "www.")
	if !strings.Contains(host, ".") || ipv4Re.MatchString(host) {
		return ""
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") {
		return ""
	}
	return host
}

// ItemIconHost picks the address an item's logo comes from: its website,
// else its first other website, else an authenticator item's domain.
func ItemIconHost(typeID string, f map[string]any) string {
	first := strings.TrimSpace(fieldString(f["website"]))
	if first == "" {
		var urls []any
		switch u := f["urls"].(type) {
		case []any:
			urls = u
		case []string:
			for _, x := range u {
				urls = append(urls, x)
			}
		case string:
			urls = []any{u}
		}
		for _, x := range urls {
			if v := strings.TrimSpace(fieldString(x)); v != "" {
				first = v
				break
			}
		}
	}
	if first == "" && typeID == "totp" {
		first = strings.TrimSpace(fieldString(f["domain"]))
	}
	return IconHost(first)
}

func init() {
	for i := range ItemPresentations {
		t := &ItemPresentations[i]
		for j := range t.Fields {
			if t.Fields[j].Section == "" {
				t.Fields[j].Section = sectionFor(t.ID, t.Fields[j])
			}
		}
	}
}

// sectionFor groups a field by what it is for: websites, two-factor codes,
// notes, files, tags and custom fields each get a card, and the rest share
// the type's main card ("Sign-in" for logins, "Details" otherwise).
func sectionFor(typeID string, f ItemField) string {
	switch {
	case f.Kind == "url" || f.Key == "urls":
		return "Websites"
	case f.Kind == "totp" || f.Kind == "codes":
		return "Two-factor"
	case f.Kind == "note" || f.Key == "notes":
		return "Notes"
	case f.Kind == "file":
		return "File"
	case f.Kind == "tags":
		return "Tags"
	case f.Kind == "custom":
		return "Custom fields"
	case typeID == "password":
		return "Sign-in"
	}
	return "Details"
}
