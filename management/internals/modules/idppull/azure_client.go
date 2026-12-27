package idppull

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

const azureGraphPageSize = "999"

type azureTokenResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int    `json:"expires_in"`
}

type azureUsersResponse struct {
	Value    []azureGraphUser `json:"value"`
	NextLink string           `json:"@odata.nextLink"`
}

type azureGraphUser struct {
	ID                string `json:"id"`
	DisplayName       string `json:"displayName"`
	Mail              string `json:"mail"`
	UserPrincipalName string `json:"userPrincipalName"`
	AccountEnabled    *bool  `json:"accountEnabled"`
}

type azureGroupsResponse struct {
	Value    []azureGraphGroup `json:"value"`
	NextLink string            `json:"@odata.nextLink"`
}

type azureGraphGroup struct {
	ID          string `json:"id"`
	DisplayName string `json:"displayName"`
}

type azureMembersResponse struct {
	Value    []azureGraphMember `json:"value"`
	NextLink string             `json:"@odata.nextLink"`
}

type azureGraphMember struct {
	ODataType string `json:"@odata.type"`
	ID        string `json:"id"`
}

// FetchAzure authenticates with Microsoft Entra ID using the OAuth2 client-credentials
// grant and fetches users, groups, and group memberships from Microsoft Graph.
func (c *ProviderClient) FetchAzure(ctx context.Context, cfg AzureFetchConfig) (*RemoteDirectorySnapshot, error) {
	tenantID, err := ValidateTenantID(cfg.TenantID)
	if err != nil {
		return nil, fmt.Errorf("validate tenant_id: %w", err)
	}
	clientID, err := ValidateClientID(cfg.ClientID)
	if err != nil {
		return nil, fmt.Errorf("validate client_id: %w", err)
	}
	if strings.TrimSpace(cfg.ClientSecret) == "" {
		return nil, errors.New("client_secret is required")
	}
	host, err := NormalizeAzureHost(string(cfg.Host))
	if err != nil {
		return nil, fmt.Errorf("validate host: %w", err)
	}

	tokenURL, tokenExpect, graphBase, graphExpect, scope, err := c.resolveAzureEndpoints(host, tenantID)
	if err != nil {
		return nil, err
	}

	accessToken, err := c.exchangeAzureToken(ctx, tokenURL, tokenExpect, clientID, cfg.ClientSecret, scope)
	if err != nil {
		return nil, err
	}

	users, err := c.listAzureUsers(ctx, graphBase, graphExpect, accessToken)
	if err != nil {
		return nil, err
	}

	groups, err := c.listAzureGroups(ctx, graphBase, graphExpect, accessToken)
	if err != nil {
		return nil, err
	}

	err = fetchGroupMembersConcurrent(ctx, groups, cfg.GroupPrefixes, cfg.UserGroupPrefixes, defaultGroupMemberConcurrency, func(fetchCtx context.Context, groupID string) ([]string, error) {
		members, memberErr := c.listAzureGroupMembers(fetchCtx, graphBase, graphExpect, accessToken, groupID)
		if memberErr != nil {
			return nil, fmt.Errorf("fetch Entra ID group members: %w", memberErr)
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

func (c *ProviderClient) resolveAzureEndpoints(
	host AzureHost,
	tenantID string,
) (tokenURL string, tokenExpect endpointExpectation, graphBase string, graphExpect endpointExpectation, scope string, err error) {
	var tokenHost, graphHost string
	switch host {
	case AzureHostMicrosoftCom:
		tokenHost = azureComTokenHost
		graphHost = azureComGraphHost
		scope = azureComGraphScope
	case AzureHostMicrosoftUS:
		tokenHost = azureUSTokenHost
		graphHost = azureUSGraphHost
		scope = azureUSGraphScope
	default:
		return "", endpointExpectation{}, "", endpointExpectation{}, "", fmt.Errorf("unsupported Azure host %q", host)
	}

	if c.testEndpoints != nil && (c.testEndpoints.AzureTokenBaseURL != "" || c.testEndpoints.AzureGraphBaseURL != "") {
		tokenBase, tExp, err := parseTestBaseURL(c.testEndpoints.AzureTokenBaseURL, "azure token")
		if err != nil {
			return "", endpointExpectation{}, "", endpointExpectation{}, "", err
		}
		gBase, gExp, err := parseTestBaseURL(c.testEndpoints.AzureGraphBaseURL, "azure graph")
		if err != nil {
			return "", endpointExpectation{}, "", endpointExpectation{}, "", err
		}
		tokenURL = tokenBase + "/" + url.PathEscape(tenantID) + "/oauth2/v2.0/token"
		tExp.pathPrefix += "/"
		graphBase = gBase + azureGraphPrefix
		gExp.pathPrefix = gExp.pathPrefix + azureGraphPrefix + "/"
		return tokenURL, tExp, graphBase, gExp, scope, nil
	}

	tokenURL = "https://" + tokenHost + "/" + url.PathEscape(tenantID) + "/oauth2/v2.0/token"
	tokenExpect = endpointExpectation{
		scheme:     "https",
		host:       tokenHost,
		pathPrefix: "/" + url.PathEscape(tenantID) + "/oauth2/v2.0/token",
	}
	graphBase = "https://" + graphHost + azureGraphPrefix
	graphExpect = endpointExpectation{
		scheme:     "https",
		host:       graphHost,
		pathPrefix: azureGraphPrefix + "/",
	}
	return tokenURL, tokenExpect, graphBase, graphExpect, scope, nil
}

func (c *ProviderClient) exchangeAzureToken(
	ctx context.Context,
	tokenURL string,
	expected endpointExpectation,
	clientID string,
	clientSecret string,
	scope string,
) (string, error) {
	form := url.Values{
		"client_id":     {clientID},
		"client_secret": {clientSecret},
		"scope":         {scope},
		"grant_type":    {"client_credentials"},
	}

	data, err := c.doValidatedRequest(ctx, http.MethodPost, tokenURL, expected, strings.NewReader(form.Encode()), map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
		"Accept":       "application/json",
	})
	if err != nil {
		return "", fmt.Errorf("entra ID OAuth token exchange: %w", err)
	}

	var tokenResp azureTokenResponse
	if err := json.Unmarshal(data, &tokenResp); err != nil {
		return "", errors.New("decode Entra ID OAuth token response")
	}
	if strings.TrimSpace(tokenResp.AccessToken) == "" {
		return "", errors.New("entra ID OAuth token response missing access_token")
	}
	return tokenResp.AccessToken, nil
}

func (c *ProviderClient) listAzureUsers(
	ctx context.Context,
	graphBase string,
	expected endpointExpectation,
	accessToken string,
) ([]RemoteUser, error) {
	query := url.Values{
		"$select": {"id,displayName,mail,userPrincipalName,accountEnabled"},
		"$top":    {azureGraphPageSize},
	}
	nextURL := graphBase + "/users?" + query.Encode()
	seenLinks := map[string]struct{}{nextURL: {}}
	users := make([]RemoteUser, 0)

	for page := 0; page < c.maxPages; page++ {
		data, err := c.doValidatedRequest(ctx, http.MethodGet, nextURL, expected, nil, map[string]string{
			"Authorization": "Bearer " + accessToken,
			"Accept":        "application/json",
		})
		if err != nil {
			return nil, fmt.Errorf("list Entra ID users: %w", err)
		}

		var resp azureUsersResponse
		if err := json.Unmarshal(data, &resp); err != nil {
			return nil, errors.New("decode Entra ID users response")
		}

		for _, u := range resp.Value {
			extID := strings.TrimSpace(u.ID)
			email := strings.TrimSpace(u.Mail)
			if email == "" {
				email = strings.TrimSpace(u.UserPrincipalName)
			}
			if extID == "" || email == "" {
				continue
			}
			name := strings.TrimSpace(u.DisplayName)
			if name == "" {
				name = email
			}
			active := true
			if u.AccountEnabled != nil {
				active = *u.AccountEnabled
			}
			users = append(users, RemoteUser{
				ExternalID: extID,
				Email:      email,
				Name:       name,
				Active:     active,
			})
		}

		next := strings.TrimSpace(resp.NextLink)
		if next == "" {
			return users, nil
		}
		if _, err := validateEndpointURL(next, expected); err != nil {
			return nil, fmt.Errorf("invalid Entra ID users @odata.nextLink: %w", err)
		}
		if _, seen := seenLinks[next]; seen {
			return nil, errors.New("entra ID users pagination cycle detected")
		}
		seenLinks[next] = struct{}{}
		nextURL = next
	}

	return nil, fmt.Errorf("entra ID users pagination exceeded maximum of %d pages", c.maxPages)
}

func (c *ProviderClient) listAzureGroups(
	ctx context.Context,
	graphBase string,
	expected endpointExpectation,
	accessToken string,
) ([]RemoteGroup, error) {
	query := url.Values{
		"$select": {"id,displayName"},
		"$top":    {azureGraphPageSize},
	}
	nextURL := graphBase + "/groups?" + query.Encode()
	seenLinks := map[string]struct{}{nextURL: {}}
	groups := make([]RemoteGroup, 0)

	for page := 0; page < c.maxPages; page++ {
		data, err := c.doValidatedRequest(ctx, http.MethodGet, nextURL, expected, nil, map[string]string{
			"Authorization": "Bearer " + accessToken,
			"Accept":        "application/json",
		})
		if err != nil {
			return nil, fmt.Errorf("list Entra ID groups: %w", err)
		}

		var resp azureGroupsResponse
		if err := json.Unmarshal(data, &resp); err != nil {
			return nil, errors.New("decode Entra ID groups response")
		}

		for _, g := range resp.Value {
			extID := strings.TrimSpace(g.ID)
			name := strings.TrimSpace(g.DisplayName)
			if extID == "" || name == "" {
				continue
			}
			groups = append(groups, RemoteGroup{
				ExternalID: extID,
				Name:       name,
			})
		}

		next := strings.TrimSpace(resp.NextLink)
		if next == "" {
			return groups, nil
		}
		if _, err := validateEndpointURL(next, expected); err != nil {
			return nil, fmt.Errorf("invalid Entra ID groups @odata.nextLink: %w", err)
		}
		if _, seen := seenLinks[next]; seen {
			return nil, errors.New("entra ID groups pagination cycle detected")
		}
		seenLinks[next] = struct{}{}
		nextURL = next
	}

	return nil, fmt.Errorf("entra ID groups pagination exceeded maximum of %d pages", c.maxPages)
}

func (c *ProviderClient) listAzureGroupMembers(
	ctx context.Context,
	graphBase string,
	expected endpointExpectation,
	accessToken string,
	groupID string,
) ([]string, error) {
	query := url.Values{
		"$select": {"id"},
		"$top":    {azureGraphPageSize},
	}
	nextURL := graphBase + "/groups/" + url.PathEscape(groupID) + "/transitiveMembers?" + query.Encode()
	seenLinks := map[string]struct{}{nextURL: {}}
	seenMembers := make(map[string]struct{})
	members := make([]string, 0)

	for page := 0; page < c.maxPages; page++ {
		data, err := c.doValidatedRequest(ctx, http.MethodGet, nextURL, expected, nil, map[string]string{
			"Authorization": "Bearer " + accessToken,
			"Accept":        "application/json",
		})
		if err != nil {
			return nil, err
		}

		var resp azureMembersResponse
		if err := json.Unmarshal(data, &resp); err != nil {
			return nil, errors.New("decode Entra ID group members response")
		}

		for _, m := range resp.Value {
			if m.ODataType != "" && !strings.EqualFold(m.ODataType, "#microsoft.graph.user") {
				continue
			}
			memberID := strings.TrimSpace(m.ID)
			if memberID == "" {
				continue
			}
			if _, exists := seenMembers[memberID]; exists {
				continue
			}
			seenMembers[memberID] = struct{}{}
			members = append(members, memberID)
		}

		next := strings.TrimSpace(resp.NextLink)
		if next == "" {
			return members, nil
		}
		if _, err := validateEndpointURL(next, expected); err != nil {
			return nil, fmt.Errorf("invalid Entra ID group members @odata.nextLink: %w", err)
		}
		if _, seen := seenLinks[next]; seen {
			return nil, errors.New("entra ID group members pagination cycle detected")
		}
		seenLinks[next] = struct{}{}
		nextURL = next
	}

	return nil, fmt.Errorf("entra ID group members pagination exceeded maximum of %d pages", c.maxPages)
}
