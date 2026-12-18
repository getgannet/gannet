package scim

import (
	"fmt"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// FilterNode is a parsed RFC 7644 Section 3.4.2.2 filter expression AST node.
type FilterNode interface {
	// Match evaluates the filter node against an attribute lookup function.
	// Lookup receives a lowercased attribute name and returns all candidate string values.
	Match(lookup func(attr string) []string) bool
}

type logicalNode struct {
	op    string
	left  FilterNode
	right FilterNode
}

func (n *logicalNode) Match(lookup func(attr string) []string) bool {
	switch n.op {
	case "and":
		return n.left.Match(lookup) && n.right.Match(lookup)
	case "or":
		return n.left.Match(lookup) || n.right.Match(lookup)
	case "not":
		return !n.left.Match(lookup)
	default:
		return false
	}
}

type compareNode struct {
	attr  string
	op    string
	value string
}

func (n *compareNode) Match(lookup func(attr string) []string) bool {
	vals := lookup(n.attr)
	if n.op == "pr" {
		for _, v := range vals {
			if v != "" {
				return true
			}
		}
		return false
	}

	target := strings.ToLower(n.value)
	if n.op == "ne" {
		if len(vals) == 0 {
			return true
		}
		for _, v := range vals {
			if strings.ToLower(v) == target {
				return false
			}
		}
		return true
	}

	for _, v := range vals {
		lv := strings.ToLower(v)
		switch n.op {
		case "eq":
			if lv == target {
				return true
			}
		case "co":
			if strings.Contains(lv, target) {
				return true
			}
		case "sw":
			if strings.HasPrefix(lv, target) {
				return true
			}
		case "ew":
			if strings.HasSuffix(lv, target) {
				return true
			}
		}
	}
	return false
}

type tokenKind int

const (
	tokEOF tokenKind = iota
	tokWord
	tokString
	tokLParen
	tokRParen
)

type filterToken struct {
	kind tokenKind
	val  string
}

// ParseFilter parses an RFC 7644 filter string into a FilterNode.
// An empty filter string returns nil, nil.
func ParseFilter(expr string) (FilterNode, error) {
	trimmed := strings.TrimSpace(expr)
	if trimmed == "" {
		return nil, nil //nolint:nilnil
	}

	tokens, err := tokenizeFilter(trimmed)
	if err != nil {
		return nil, NewProtocolError(400, ErrorTypeInvalidFilter, err.Error())
	}

	p := &filterParser{tokens: tokens}
	node, err := p.parseOr()
	if err != nil {
		return nil, NewProtocolError(400, ErrorTypeInvalidFilter, err.Error())
	}
	if p.peek().kind != tokEOF {
		return nil, NewProtocolError(400, ErrorTypeInvalidFilter, fmt.Sprintf("unexpected token %q in filter", p.peek().val))
	}
	return node, nil
}

// ParseMemberRemoveFilter parses a PatchOp path such as `members[value eq "user-123"]`
// or compound filters like `members[value eq "user-123" and type eq "User"]`, returning
// the matched member value and true if the path is a member value filter.
func ParseMemberRemoveFilter(path string) (string, bool, error) {
	trimmed := strings.TrimSpace(path)
	lower := strings.ToLower(trimmed)
	if !strings.HasPrefix(lower, "members[") || !strings.HasSuffix(trimmed, "]") {
		return "", false, nil
	}
	inner := strings.TrimSpace(trimmed[len("members[") : len(trimmed)-1])
	node, err := ParseFilter(inner)
	if err != nil {
		return "", true, err
	}
	memberID, ok := extractMemberValueFromFilter(node)
	if !ok || memberID == "" {
		return "", true, NewProtocolError(400, ErrorTypeInvalidPath, fmt.Sprintf("unsupported member filter path %q", path))
	}
	return memberID, true, nil
}

func extractMemberValueFromFilter(node FilterNode) (string, bool) {
	switch n := node.(type) {
	case *compareNode:
		if n.attr == "value" && n.op == "eq" && n.value != "" {
			return n.value, true
		}
		return "", false
	case *logicalNode:
		if n.op != "and" {
			return "", false
		}
		leftVal, leftOK := extractMemberValueFromFilter(n.left)
		rightVal, rightOK := extractMemberValueFromFilter(n.right)
		switch {
		case leftOK && rightOK:
			if leftVal != rightVal {
				return "", false
			}
			return leftVal, true
		case leftOK:
			return leftVal, true
		case rightOK:
			return rightVal, true
		default:
			return "", false
		}
	default:
		return "", false
	}
}

func tokenizeFilter(input string) ([]filterToken, error) {
	var tokens []filterToken
	i := 0
	n := len(input)

	for i < n {
		r, size := utf8.DecodeRuneInString(input[i:])
		if unicode.IsSpace(r) {
			i += size
			continue
		}

		switch input[i] {
		case '(':
			tokens = append(tokens, filterToken{kind: tokLParen, val: "("})
			i++
		case ')':
			tokens = append(tokens, filterToken{kind: tokRParen, val: ")"})
			i++
		case '"':
			str, next, err := scanQuotedString(input, i)
			if err != nil {
				return nil, err
			}
			tokens = append(tokens, filterToken{kind: tokString, val: str})
			i = next
		default:
			word, next, err := scanFilterWord(input, i)
			if err != nil {
				return nil, err
			}
			tokens = append(tokens, filterToken{kind: tokWord, val: word})
			i = next
		}
	}

	tokens = append(tokens, filterToken{kind: tokEOF})
	return tokens, nil
}

func scanQuotedString(input string, start int) (string, int, error) {
	var b strings.Builder
	i := start + 1
	for i < len(input) {
		ch := input[i]
		if ch == '\\' {
			if i+1 >= len(input) {
				return "", 0, fmt.Errorf("unterminated escape sequence in filter string")
			}
			b.WriteByte(input[i+1])
			i += 2
			continue
		}
		if ch == '"' {
			return b.String(), i + 1, nil
		}
		b.WriteByte(ch)
		i++
	}
	return "", 0, fmt.Errorf("unterminated string literal in filter")
}

// scanFilterWord reads an attribute path (including bracketed value-path selectors
// such as emails[type eq "work"].value), operator, or unquoted literal.
func scanFilterWord(input string, start int) (string, int, error) {
	i := start
	bracketDepth := 0
	inQuote := false
	for i < len(input) {
		ch := input[i]
		if inQuote {
			if ch == '\\' && i+1 < len(input) {
				i += 2
				continue
			}
			if ch == '"' {
				inQuote = false
			}
			i++
			continue
		}
		if ch == '[' {
			bracketDepth++
			i++
			continue
		}
		if ch == ']' {
			if bracketDepth == 0 {
				return "", 0, fmt.Errorf("unexpected ']' in filter")
			}
			bracketDepth--
			i++
			continue
		}
		if bracketDepth > 0 {
			if ch == '"' {
				inQuote = true
			}
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(input[i:])
		if unicode.IsSpace(r) || ch == '(' || ch == ')' || ch == '"' {
			break
		}
		i += size
	}
	if bracketDepth != 0 || inQuote {
		return "", 0, fmt.Errorf("unclosed bracket expression in filter")
	}
	return input[start:i], i, nil
}

type filterParser struct {
	tokens []filterToken
	pos    int
}

func (p *filterParser) peek() filterToken {
	if p.pos >= len(p.tokens) {
		return filterToken{kind: tokEOF}
	}
	return p.tokens[p.pos]
}

func (p *filterParser) next() filterToken {
	tok := p.peek()
	if p.pos < len(p.tokens) {
		p.pos++
	}
	return tok
}

func (p *filterParser) parseOr() (FilterNode, error) {
	left, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	for p.peek().kind == tokWord && strings.EqualFold(p.peek().val, "or") {
		p.next()
		right, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		left = &logicalNode{op: "or", left: left, right: right}
	}
	return left, nil
}

func (p *filterParser) parseAnd() (FilterNode, error) {
	left, err := p.parseNot()
	if err != nil {
		return nil, err
	}
	for p.peek().kind == tokWord && strings.EqualFold(p.peek().val, "and") {
		p.next()
		right, err := p.parseNot()
		if err != nil {
			return nil, err
		}
		left = &logicalNode{op: "and", left: left, right: right}
	}
	return left, nil
}

func (p *filterParser) parseNot() (FilterNode, error) {
	if p.peek().kind == tokWord && strings.EqualFold(p.peek().val, "not") {
		p.next()
		operand, err := p.parseNot()
		if err != nil {
			return nil, err
		}
		return &logicalNode{op: "not", left: operand}, nil
	}
	return p.parsePrimary()
}

func (p *filterParser) parsePrimary() (FilterNode, error) {
	tok := p.peek()
	if tok.kind == tokLParen {
		p.next()
		inner, err := p.parseOr()
		if err != nil {
			return nil, err
		}
		if p.peek().kind != tokRParen {
			return nil, fmt.Errorf("expected closing ')' in filter")
		}
		p.next()
		return inner, nil
	}
	return p.parseComparison()
}

func (p *filterParser) parseComparison() (FilterNode, error) {
	attrTok := p.next()
	if attrTok.kind != tokWord {
		return nil, fmt.Errorf("expected attribute name in filter, got %q", attrTok.val)
	}

	opTok := p.next()
	if opTok.kind != tokWord {
		return nil, fmt.Errorf("expected filter operator after %q", attrTok.val)
	}

	op := strings.ToLower(opTok.val)
	attr := normalizeFilterAttr(attrTok.val)

	if op == "pr" {
		return &compareNode{attr: attr, op: op}, nil
	}

	switch op {
	case "eq", "ne", "co", "sw", "ew":
	default:
		return nil, fmt.Errorf("unsupported filter operator %q", opTok.val)
	}

	valTok := p.next()
	if valTok.kind != tokString && valTok.kind != tokWord {
		return nil, fmt.Errorf("expected comparison value after operator %q", opTok.val)
	}

	return &compareNode{attr: attr, op: op, value: valTok.val}, nil
}

// normalizeFilterAttr lowercases an attribute path and simplifies standard SCIM
// value-path forms like `emails[type eq "work"].value` to `emails.value`.
func normalizeFilterAttr(attr string) string {
	lower := strings.ToLower(strings.TrimSpace(attr))
	// Strip optional core schema prefixes.
	lower = strings.TrimPrefix(lower, strings.ToLower(SchemaUser)+":")
	lower = strings.TrimPrefix(lower, strings.ToLower(SchemaGroup)+":")

	if idx := strings.IndexByte(lower, '['); idx >= 0 {
		if end := strings.IndexByte(lower[idx:], ']'); end >= 0 {
			return lower[:idx] + lower[idx+end+1:]
		}
	}
	return lower
}

// MatchUser evaluates a parsed FilterNode against a UserMapping.
func MatchUser(node FilterNode, u *UserMapping) bool {
	if node == nil {
		return true
	}
	return node.Match(func(attr string) []string {
		switch attr {
		case "id":
			return []string{u.ID}
		case "externalid":
			if u.ExternalID == "" {
				return nil
			}
			return []string{u.ExternalID}
		case "username":
			return []string{u.UserName}
		case "displayname":
			if u.DisplayName == "" {
				return nil
			}
			return []string{u.DisplayName}
		case "active":
			return []string{strconv.FormatBool(u.Active)}
		case "emails", "emails.value":
			email := u.EffectiveEmail()
			if email == "" {
				return nil
			}
			return []string{email}
		case "name.givenname":
			if u.GivenName == "" {
				return nil
			}
			return []string{u.GivenName}
		case "name.familyname":
			if u.FamilyName == "" {
				return nil
			}
			return []string{u.FamilyName}
		case "name.formatted":
			name := u.EffectiveName()
			if name == "" {
				return nil
			}
			return []string{name}
		default:
			return nil
		}
	})
}

// MatchGroup evaluates a parsed FilterNode against a GroupMapping.
func MatchGroup(node FilterNode, g *GroupMapping) bool {
	if node == nil {
		return true
	}
	return node.Match(func(attr string) []string {
		switch attr {
		case "id":
			return []string{g.ID}
		case "externalid":
			if g.ExternalID == "" {
				return nil
			}
			return []string{g.ExternalID}
		case "displayname":
			return []string{g.DisplayName}
		case "members", "members.value":
			return g.MemberIDs
		default:
			return nil
		}
	})
}
