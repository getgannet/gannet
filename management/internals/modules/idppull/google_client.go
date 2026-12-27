package idppull

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	googleDirectoryScopes = "https://www.googleapis.com/auth/admin.directory.user.readonly " +
		"https://www.googleapis.com/auth/admin.directory.group.readonly " +
		"https://www.googleapis.com/auth/admin.directory.group.member.readonly"
	googleJWTGrantType    = "urn:ietf:params:oauth:grant-type:jwt-bearer"
	googleUserPageSize    = "500"
	googleGroupPageSize   = "200"
	googleMemberPageSize  = "200"
	googleJWTExpiryWindow = time.Hour
)

type googleTokenResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int    `json:"expires_in"`
}

type googleUsersResponse struct {
	Users         []googleDirectoryUser `json:"users"`
	NextPageToken string                `json:"nextPageToken"`
}

type googleDirectoryUser struct {
	ID           string `json:"id"`
	PrimaryEmail string `json:"primaryEmail"`
	Suspended    bool   `json:"suspended"`
	Archived     bool   `json:"archived"`
	Name         *struct {
		FullName   string `json:"fullName"`
		GivenName  string `json:"givenName"`
		FamilyName string `json:"familyName"`
	} `json:"name"`
}

type googleGroupsResponse struct {
	Groups        []googleDirectoryGroup `json:"groups"`
	NextPageToken string                 `json:"nextPageToken"`
}

type googleDirectoryGroup struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Email string `json:"email"`
}

type googleMembersResponse struct {
	Members       []googleDirectoryMember `json:"members"`
	NextPageToken string                  `json:"nextPageToken"`
}

type googleDirectoryMember struct {
	ID    string `json:"id"`
	Email string `json:"email"`
	Type  string `json:"type"`
}

// FetchGoogle authenticates with Google OAuth2 using an RS256 service account JWT
// assertion and fetches users, groups, and group memberships from the Google
// Workspace Admin SDK Directory API.
func (c *ProviderClient) FetchGoogle(ctx context.Context, cfg GoogleFetchConfig) (*RemoteDirectorySnapshot, error) {
	customerID, err := ValidateCustomerID(cfg.CustomerID)
	if err != nil {
		return nil, fmt.Errorf("validate customer_id: %w", err)
	}

	saKey, err := ParseGoogleServiceAccountKey(cfg.ServiceAccountKey)
	if err != nil {
		return nil, fmt.Errorf("parse Google service account key: %w", err)
	}

	tokenURL, tokenExpect, dirBase, dirExpect, err := c.resolveGoogleEndpoints()
	if err != nil {
		return nil, err
	}

	assertion, err := buildGoogleJWTAssertion(saKey, googleOAuthEndpoint, c.now().UTC())
	if err != nil {
		return nil, fmt.Errorf("sign Google JWT assertion: %w", err)
	}

	accessToken, err := c.exchangeGoogleToken(ctx, tokenURL, tokenExpect, assertion)
	if err != nil {
		return nil, err
	}

	users, emailToExtID, err := c.listGoogleUsers(ctx, dirBase, dirExpect, accessToken, customerID)
	if err != nil {
		return nil, err
	}

	groups, err := c.listGoogleGroups(ctx, dirBase, dirExpect, accessToken, customerID)
	if err != nil {
		return nil, err
	}

	err = fetchGroupMembersConcurrent(ctx, groups, cfg.GroupPrefixes, cfg.UserGroupPrefixes, defaultGroupMemberConcurrency, func(fetchCtx context.Context, groupID string) ([]string, error) {
		members, memberErr := c.listGoogleGroupMembers(fetchCtx, dirBase, dirExpect, accessToken, groupID, emailToExtID)
		if memberErr != nil {
			return nil, fmt.Errorf("fetch Google group members: %w", memberErr)
		}
		return members, nil
	})
	if err != nil {
		return nil, err
	}

	return &RemoteDirectorySnapshot{
		Users:  users,
		Groups: groups,
	}, nil
}

func (c *ProviderClient) resolveGoogleEndpoints() (string, endpointExpectation, string, endpointExpectation, error) {
	if c.testEndpoints != nil && (c.testEndpoints.GoogleTokenURL != "" || c.testEndpoints.GoogleDirectoryBaseURL != "") {
		tokenURL, tokenExpect, err := parseTestBaseURL(c.testEndpoints.GoogleTokenURL, "google token")
		if err != nil {
			return "", endpointExpectation{}, "", endpointExpectation{}, err
		}
		dirBase, dirExpect, err := parseTestBaseURL(c.testEndpoints.GoogleDirectoryBaseURL, "google directory")
		if err != nil {
			return "", endpointExpectation{}, "", endpointExpectation{}, err
		}
		return tokenURL, tokenExpect, dirBase, dirExpect, nil
	}

	tokenExpect := endpointExpectation{
		scheme:     "https",
		host:       googleOAuthHost,
		pathPrefix: "/token",
	}
	dirExpect := endpointExpectation{
		scheme:     "https",
		host:       googleDirectoryHost,
		pathPrefix: googleDirectoryPrefix,
	}
	return googleOAuthEndpoint, tokenExpect, googleDirectoryBase, dirExpect, nil
}

func buildGoogleJWTAssertion(saKey *GoogleServiceAccountKey, audience string, now time.Time) (string, error) {
	if saKey == nil || saKey.ParsedKey == nil {
		return "", errors.New("missing parsed RSA private key")
	}

	header := map[string]string{
		"alg": "RS256",
		"typ": "JWT",
	}
	if saKey.PrivateKeyID != "" {
		header["kid"] = saKey.PrivateKeyID
	}

	claims := map[string]any{
		"iss":   saKey.ClientEmail,
		"scope": googleDirectoryScopes,
		"aud":   audience,
		"iat":   now.Unix(),
		"exp":   now.Add(googleJWTExpiryWindow).Unix(),
	}

	headerJSON, err := json.Marshal(header)
	if err != nil {
		return "", fmt.Errorf("marshal JWT header: %w", err)
	}
	claimsJSON, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("marshal JWT claims: %w", err)
	}

	signingInput := base64.RawURLEncoding.EncodeToString(headerJSON) + "." +
		base64.RawURLEncoding.EncodeToString(claimsJSON)

	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, saKey.ParsedKey, crypto.SHA256, digest[:])
	if err != nil {
		return "", fmt.Errorf("sign RS256 digest: %w", err)
	}

	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func (c *ProviderClient) exchangeGoogleToken(
	ctx context.Context,
	tokenURL string,
	expected endpointExpectation,
	assertion string,
) (string, error) {
	form := url.Values{
		"grant_type": {googleJWTGrantType},
		"assertion":  {assertion},
	}

	data, err := c.doValidatedRequest(ctx, http.MethodPost, tokenURL, expected, strings.NewReader(form.Encode()), map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
		"Accept":       "application/json",
	})
	if err != nil {
		return "", fmt.Errorf("exchange Google OAuth token: %w", err)
	}

	var tokenResp googleTokenResponse
	if err := json.Unmarshal(data, &tokenResp); err != nil {
		return "", errors.New("decode Google OAuth token response")
	}
	if strings.TrimSpace(tokenResp.AccessToken) == "" {
		return "", errors.New("missing access_token in Google OAuth token response")
	}
	return tokenResp.AccessToken, nil
}

func (c *ProviderClient) listGoogleUsers(
	ctx context.Context,
	dirBase string,
	expected endpointExpectation,
	accessToken string,
	customerID string,
) ([]RemoteUser, map[string]string, error) {
	users := make([]RemoteUser, 0)
	emailToExtID := make(map[string]string)
	seenTokens := make(map[string]struct{})
	pageToken := ""

	for page := 0; page < c.maxPages; page++ {
		query := url.Values{
			"customer":   {customerID},
			"maxResults": {googleUserPageSize},
		}
		if pageToken != "" {
			query.Set("pageToken", pageToken)
		}

		reqURL := dirBase + "/users?" + query.Encode()
		data, err := c.doValidatedRequest(ctx, http.MethodGet, reqURL, expected, nil, map[string]string{
			"Authorization": "Bearer " + accessToken,
			"Accept":        "application/json",
		})
		if err != nil {
			return nil, nil, fmt.Errorf("list Google users: %w", err)
		}

		var resp googleUsersResponse
		if err := json.Unmarshal(data, &resp); err != nil {
			return nil, nil, errors.New("decode Google users response")
		}

		for _, u := range resp.Users {
			extID := strings.TrimSpace(u.ID)
			email := strings.TrimSpace(u.PrimaryEmail)
			if extID == "" || email == "" {
				continue
			}
			name := googleUserDisplayName(u, email)
			users = append(users, RemoteUser{
				ExternalID: extID,
				Email:      email,
				Name:       name,
				Active:     !u.Suspended && !u.Archived,
			})
			emailToExtID[strings.ToLower(email)] = extID
		}

		next := strings.TrimSpace(resp.NextPageToken)
		if next == "" {
			return users, emailToExtID, nil
		}
		if _, seen := seenTokens[next]; seen {
			return nil, nil, errors.New("pagination cycle detected while listing Google users")
		}
		seenTokens[next] = struct{}{}
		pageToken = next
	}

	return nil, nil, fmt.Errorf("pagination exceeded maximum of %d pages while listing Google users", c.maxPages)
}

func (c *ProviderClient) listGoogleGroups(
	ctx context.Context,
	dirBase string,
	expected endpointExpectation,
	accessToken string,
	customerID string,
) ([]RemoteGroup, error) {
	groups := make([]RemoteGroup, 0)
	seenTokens := make(map[string]struct{})
	pageToken := ""

	for page := 0; page < c.maxPages; page++ {
		query := url.Values{
			"customer":   {customerID},
			"maxResults": {googleGroupPageSize},
		}
		if pageToken != "" {
			query.Set("pageToken", pageToken)
		}

		reqURL := dirBase + "/groups?" + query.Encode()
		data, err := c.doValidatedRequest(ctx, http.MethodGet, reqURL, expected, nil, map[string]string{
			"Authorization": "Bearer " + accessToken,
			"Accept":        "application/json",
		})
		if err != nil {
			return nil, fmt.Errorf("list Google groups: %w", err)
		}

		var resp googleGroupsResponse
		if err := json.Unmarshal(data, &resp); err != nil {
			return nil, errors.New("decode Google groups response")
		}

		for _, g := range resp.Groups {
			extID := strings.TrimSpace(g.ID)
			name := strings.TrimSpace(g.Name)
			if name == "" {
				name = strings.TrimSpace(g.Email)
			}
			if extID == "" || name == "" {
				continue
			}
			groups = append(groups, RemoteGroup{
				ExternalID: extID,
				Name:       name,
			})
		}

		next := strings.TrimSpace(resp.NextPageToken)
		if next == "" {
			return groups, nil
		}
		if _, seen := seenTokens[next]; seen {
			return nil, errors.New("pagination cycle detected while listing Google groups")
		}
		seenTokens[next] = struct{}{}
		pageToken = next
	}

	return nil, fmt.Errorf("pagination exceeded maximum of %d pages while listing Google groups", c.maxPages)
}

func (c *ProviderClient) listGoogleGroupMembers(
	ctx context.Context,
	dirBase string,
	expected endpointExpectation,
	accessToken string,
	groupID string,
	emailToExtID map[string]string,
) ([]string, error) {
	members := make([]string, 0)
	seenMembers := make(map[string]struct{})
	seenTokens := make(map[string]struct{})
	pageToken := ""

	escapedGroupID := url.PathEscape(groupID)
	for page := 0; page < c.maxPages; page++ {
		query := url.Values{
			"maxResults":               {googleMemberPageSize},
			"includeDerivedMembership": {"true"},
		}
		if pageToken != "" {
			query.Set("pageToken", pageToken)
		}

		reqURL := dirBase + "/groups/" + escapedGroupID + "/members?" + query.Encode()
		data, err := c.doValidatedRequest(ctx, http.MethodGet, reqURL, expected, nil, map[string]string{
			"Authorization": "Bearer " + accessToken,
			"Accept":        "application/json",
		})
		if err != nil {
			return nil, err
		}

		var resp googleMembersResponse
		if err := json.Unmarshal(data, &resp); err != nil {
			return nil, errors.New("decode Google group members response")
		}

		for _, m := range resp.Members {
			if m.Type != "" && !strings.EqualFold(m.Type, "USER") {
				continue
			}
			memberID := strings.TrimSpace(m.ID)
			if memberID == "" && m.Email != "" {
				memberID = emailToExtID[strings.ToLower(strings.TrimSpace(m.Email))]
			}
			if memberID == "" {
				continue
			}
			if _, exists := seenMembers[memberID]; exists {
				continue
			}
			seenMembers[memberID] = struct{}{}
			members = append(members, memberID)
		}

		next := strings.TrimSpace(resp.NextPageToken)
		if next == "" {
			return members, nil
		}
		if _, seen := seenTokens[next]; seen {
			return nil, errors.New("pagination cycle detected while listing Google group members")
		}
		seenTokens[next] = struct{}{}
		pageToken = next
	}

	return nil, fmt.Errorf("pagination exceeded maximum of %d pages while listing Google group members", c.maxPages)
}

func googleUserDisplayName(u googleDirectoryUser, fallback string) string {
	if u.Name != nil {
		if full := strings.TrimSpace(u.Name.FullName); full != "" {
			return full
		}
		combined := strings.TrimSpace(strings.TrimSpace(u.Name.GivenName) + " " + strings.TrimSpace(u.Name.FamilyName))
		if combined != "" {
			return combined
		}
	}
	return fallback
}
