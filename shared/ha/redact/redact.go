package redact

import (
	"net/url"
	"regexp"
	"strings"
)

var (
	// urlWithUserinfoPattern matches scheme://userinfo@ segments inside arbitrary
	// error or log text so credentials embedded in third-party errors are stripped.
	urlWithUserinfoPattern = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)([^\s"'<>]+)@`)

	// dsnPasswordPattern matches key=value password pairs in PostgreSQL DSN strings.
	dsnPasswordPattern = regexp.MustCompile(`(?i)(\bpassword\s*=\s*)('[^']*'|[^\s]+)`)

	sensitiveQueryParams = map[string]struct{}{
		"access_token": {},
		"api_key":      {},
		"apikey":       {},
		"auth":         {},
		"pass":         {},
		"passwd":       {},
		"password":     {},
		"secret":       {},
		"token":        {},
	}
)

// URL returns raw with any userinfo and sensitive query parameter values stripped.
// Malformed URLs that contain credentials still have their userinfo removed.
func URL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}

	schemeIdx := strings.Index(trimmed, "://")
	if schemeIdx == -1 {
		return redactNoScheme(trimmed)
	}

	// If a fragment delimiter appears before '@' (for example an unescaped '#' in
	// a password), url.Parse would misclassify credentials as host/fragment.
	if hasUnparsedUserinfo(trimmed[schemeIdx+3:]) {
		return fallbackRedactURL(trimmed, schemeIdx)
	}

	parsed, err := url.Parse(trimmed)
	if err != nil {
		return fallbackRedactURL(trimmed, schemeIdx)
	}

	parsed.User = nil
	redactQuery(parsed)
	return parsed.String()
}

// URLList redacts every URL in a comma-separated endpoint list.
func URLList(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return ""
	}
	parts := strings.Split(raw, ",")
	redacted := make([]string, len(parts))
	for i, part := range parts {
		redacted[i] = URL(part)
	}
	return strings.Join(redacted, ",")
}

// String strips embedded URL userinfo and DSN passwords from arbitrary text.
func String(text string) string {
	if text == "" {
		return ""
	}
	cleaned := urlWithUserinfoPattern.ReplaceAllString(text, "$1")
	cleaned = dsnPasswordPattern.ReplaceAllString(cleaned, "${1}<redacted>")
	return cleaned
}

// Error returns a sanitized error whose message has credentials stripped while
// preserving the error chain for errors.Is and errors.As checks.
func Error(err error) error {
	if err == nil {
		return nil
	}
	return &redactedError{
		msg: String(err.Error()),
		err: err,
	}
}

// ErrorString returns the redacted string representation of err, or empty when nil.
func ErrorString(err error) string {
	if err == nil {
		return ""
	}
	return String(err.Error())
}

type redactedError struct {
	msg string
	err error
}

func (e *redactedError) Error() string {
	return e.msg
}

func (e *redactedError) Unwrap() error {
	return e.err
}

func hasUnparsedUserinfo(afterScheme string) bool {
	atIdx := strings.LastIndex(afterScheme, "@")
	if atIdx == -1 {
		return false
	}
	beforeAt := afterScheme[:atIdx]
	return strings.ContainsAny(beforeAt, "#")
}

func fallbackRedactURL(raw string, schemeIdx int) string {
	prefix := raw[:schemeIdx+3]
	rest := raw[schemeIdx+3:]

	authorityEnd := strings.IndexAny(rest, "/?")
	authority := rest
	suffix := ""
	if authorityEnd != -1 {
		authority = rest[:authorityEnd]
		suffix = rest[authorityEnd:]
	}

	if atIdx := strings.LastIndex(authority, "@"); atIdx != -1 {
		authority = authority[atIdx+1:]
	} else if atIdx := strings.LastIndex(rest, "@"); atIdx != -1 {
		afterAt := rest[atIdx+1:]
		if slashOrQuery := strings.IndexAny(afterAt, "/?"); slashOrQuery != -1 {
			authority = afterAt[:slashOrQuery]
			suffix = afterAt[slashOrQuery:]
		} else {
			authority = afterAt
			suffix = ""
		}
	}

	if suffix != "" {
		suffix = redactRawQuerySuffix(suffix)
	}
	return prefix + authority + suffix
}

func redactNoScheme(raw string) string {
	if atIdx := strings.LastIndex(raw, "@"); atIdx != -1 {
		return raw[atIdx+1:]
	}
	return String(raw)
}

func redactQuery(u *url.URL) {
	if u.RawQuery == "" {
		return
	}
	values := u.Query()
	changed := false
	for k := range values {
		if _, sensitive := sensitiveQueryParams[strings.ToLower(k)]; sensitive {
			values.Set(k, "redacted")
			changed = true
		}
	}
	if changed {
		u.RawQuery = values.Encode()
	}
}

func redactRawQuerySuffix(suffix string) string {
	qIdx := strings.Index(suffix, "?")
	if qIdx == -1 {
		return suffix
	}
	pathPart := suffix[:qIdx]
	queryPart := suffix[qIdx+1:]
	values, err := url.ParseQuery(queryPart)
	if err != nil {
		return pathPart + "?<redacted>"
	}
	changed := false
	for k := range values {
		if _, sensitive := sensitiveQueryParams[strings.ToLower(k)]; sensitive {
			values.Set(k, "redacted")
			changed = true
		}
	}
	if !changed {
		return suffix
	}
	return pathPart + "?" + values.Encode()
}
