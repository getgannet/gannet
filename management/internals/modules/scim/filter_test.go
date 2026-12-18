package scim

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseAndMatchUserFilters(t *testing.T) {
	alice := &UserMapping{
		ID:          "u-1",
		ExternalID:  "ext-alice",
		UserName:    "Alice@Example.com",
		DisplayName: "Alice Example",
		GivenName:   "Alice",
		FamilyName:  "Example",
		Email:       "alice@example.com",
		Active:      true,
	}
	bob := &UserMapping{
		ID:          "u-2",
		ExternalID:  "",
		UserName:    "bob@example.com",
		DisplayName: "Bob Builder",
		GivenName:   "Bob",
		FamilyName:  "Builder",
		Email:       "bob@example.com",
		Active:      false,
	}

	tests := []struct {
		name       string
		expr       string
		wantAlice  bool
		wantBob    bool
		expectFail bool
	}{
		{name: "empty filter matches all", expr: "", wantAlice: true, wantBob: true},
		{name: "userName eq case-insensitive", expr: `userName eq "alice@example.com"`, wantAlice: true, wantBob: false},
		{name: "externalId eq", expr: `externalId eq "ext-alice"`, wantAlice: true, wantBob: false},
		{name: "externalId pr", expr: `externalId pr`, wantAlice: true, wantBob: false},
		{name: "emails value path", expr: `emails[type eq "work"].value eq "bob@example.com"`, wantAlice: false, wantBob: true},
		{name: "active boolean", expr: `active eq true`, wantAlice: true, wantBob: false},
		{name: "and expression", expr: `userName sw "alice" and active eq true`, wantAlice: true, wantBob: false},
		{name: "or expression", expr: `userName eq "alice@example.com" or userName eq "bob@example.com"`, wantAlice: true, wantBob: true},
		{name: "not expression with parens", expr: `not (active eq true)`, wantAlice: false, wantBob: true},
		{name: "contains and endsWith", expr: `displayName co "Build" and userName ew "example.com"`, wantAlice: false, wantBob: true},
		{name: "ne operator", expr: `userName ne "alice@example.com"`, wantAlice: false, wantBob: true},
		{name: "invalid operator", expr: `userName gt "a"`, expectFail: true},
		{name: "unterminated string", expr: `userName eq "alice`, expectFail: true},
		{name: "missing closing paren", expr: `(userName eq "alice"`, expectFail: true},
		{name: "trailing garbage", expr: `userName eq "alice" extra`, expectFail: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			node, err := ParseFilter(tc.expr)
			if tc.expectFail {
				require.Error(t, err)
				var protoErr *ProtocolError
				require.ErrorAs(t, err, &protoErr)
				assert.Equal(t, ErrorTypeInvalidFilter, protoErr.SCIMType)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.wantAlice, MatchUser(node, alice), "alice match")
			assert.Equal(t, tc.wantBob, MatchUser(node, bob), "bob match")
		})
	}
}

func TestParseAndMatchGroupFilters(t *testing.T) {
	eng := &GroupMapping{
		ID:          "g-1",
		ExternalID:  "ext-eng",
		DisplayName: "nb-engineering",
		MemberIDs:   []string{"u-1", "u-2"},
	}
	sales := &GroupMapping{
		ID:          "g-2",
		ExternalID:  "ext-sales",
		DisplayName: "sales",
		MemberIDs:   []string{"u-3"},
	}

	node, err := ParseFilter(`displayName eq "nb-engineering"`)
	require.NoError(t, err)
	assert.True(t, MatchGroup(node, eng))
	assert.False(t, MatchGroup(node, sales))

	node, err = ParseFilter(`externalId eq "ext-sales"`)
	require.NoError(t, err)
	assert.False(t, MatchGroup(node, eng))
	assert.True(t, MatchGroup(node, sales))
}

func TestParseMemberRemoveFilter(t *testing.T) {
	id, matched, err := ParseMemberRemoveFilter(`members[value eq "user-42"]`)
	require.NoError(t, err)
	assert.True(t, matched)
	assert.Equal(t, "user-42", id)

	id, matched, err = ParseMemberRemoveFilter(`members[value eq "user-42" and type eq "User"]`)
	require.NoError(t, err)
	assert.True(t, matched)
	assert.Equal(t, "user-42", id)

	id, matched, err = ParseMemberRemoveFilter(`members[type eq "User" and value eq "user-99"]`)
	require.NoError(t, err)
	assert.True(t, matched)
	assert.Equal(t, "user-99", id)

	_, matched, err = ParseMemberRemoveFilter(`members[value eq "u1" or value eq "u2"]`)
	assert.True(t, matched)
	assert.Error(t, err)

	_, matched, err = ParseMemberRemoveFilter(`members[value eq "u1" and value eq "u2"]`)
	assert.True(t, matched)
	assert.Error(t, err)

	_, matched, err = ParseMemberRemoveFilter(`members`)
	require.NoError(t, err)
	assert.False(t, matched)

	_, matched, err = ParseMemberRemoveFilter(`members[display eq "Bob"]`)
	assert.True(t, matched)
	assert.Error(t, err)
}

func TestParseFilter_UnicodeWhitespaceAndValues(t *testing.T) {
	u := &UserMapping{
		ID:          "u-unicode",
		UserName:    "bjorn@example.com",
		DisplayName: "Björn Lindström",
	}
	// Includes U+00A0 non-breaking space between tokens and multi-byte runes in value.
	node, err := ParseFilter("displayName\u00a0eq\u00a0\"Björn Lindström\"")
	require.NoError(t, err)
	assert.True(t, MatchUser(node, u))
}
