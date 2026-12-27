package scim

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	// ContentType is the RFC 7644 media type for SCIM JSON payloads.
	ContentType = "application/scim+json; charset=utf-8"

	// SchemaUser is the RFC 7643 core User schema URN.
	SchemaUser = "urn:ietf:params:scim:schemas:core:2.0:User"
	// SchemaGroup is the RFC 7643 core Group schema URN.
	SchemaGroup = "urn:ietf:params:scim:schemas:core:2.0:Group"
	// SchemaListResponse is the RFC 7644 ListResponse schema URN.
	SchemaListResponse = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
	// SchemaPatchOp is the RFC 7644 PatchOp schema URN.
	SchemaPatchOp = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
	// SchemaError is the RFC 7644 Error response schema URN.
	SchemaError = "urn:ietf:params:scim:api:messages:2.0:Error"
	// SchemaServiceProviderConfig is the RFC 7643 ServiceProviderConfig schema URN.
	SchemaServiceProviderConfig = "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"
	// SchemaResourceType is the RFC 7643 ResourceType schema URN.
	SchemaResourceType = "urn:ietf:params:scim:schemas:core:2.0:ResourceType"
	// SchemaDefinition is the RFC 7643 Schema definition URN.
	SchemaDefinition = "urn:ietf:params:scim:schemas:core:2.0:Schema"

	// DefaultPageSize is the default count for SCIM list responses.
	DefaultPageSize = 100
	// MaxPageSize is the maximum count for SCIM list responses.
	MaxPageSize = 200
)

// ErrorType is an RFC 7644 Section 3.12 scimType error keyword.
type ErrorType string

const (
	// ErrorTypeInvalidFilter indicates a malformed or unsupported filter expression.
	ErrorTypeInvalidFilter ErrorType = "invalidFilter"
	// ErrorTypeInvalidSyntax indicates a malformed request body or syntax error.
	ErrorTypeInvalidSyntax ErrorType = "invalidSyntax"
	// ErrorTypeInvalidPath indicates an invalid PatchOp path expression.
	ErrorTypeInvalidPath ErrorType = "invalidPath"
	// ErrorTypeInvalidValue indicates an invalid or missing attribute value.
	ErrorTypeInvalidValue ErrorType = "invalidValue"
	// ErrorTypeUniqueness indicates a uniqueness constraint violation.
	ErrorTypeUniqueness ErrorType = "uniqueness"
	// ErrorTypeMutability indicates an attempt to mutate a read-only attribute.
	ErrorTypeMutability ErrorType = "mutability"
	// ErrorTypeNoTarget indicates a PatchOp target path matched no attribute.
	ErrorTypeNoTarget ErrorType = "noTarget"
)

// ProtocolError represents an RFC 7644 SCIM error with HTTP status and optional scimType.
type ProtocolError struct {
	Status   int
	SCIMType ErrorType
	Detail   string
}

// Error returns the error detail string.
func (e *ProtocolError) Error() string {
	if e.Detail != "" {
		return e.Detail
	}
	return http.StatusText(e.Status)
}

// NewProtocolError creates a new SCIM protocol error.
func NewProtocolError(httpStatus int, scimType ErrorType, detail string) *ProtocolError {
	return &ProtocolError{
		Status:   httpStatus,
		SCIMType: scimType,
		Detail:   detail,
	}
}

// ErrorResponse is the RFC 7644 Section 3.12 JSON error body.
type ErrorResponse struct {
	Schemas  []string  `json:"schemas"`
	Status   string    `json:"status"`
	SCIMType ErrorType `json:"scimType,omitempty"`
	Detail   string    `json:"detail,omitempty"`
}

// Meta holds RFC 7643 Section 3.1 resource metadata.
type Meta struct {
	ResourceType string `json:"resourceType"`
	Created      string `json:"created,omitempty"`
	LastModified string `json:"lastModified,omitempty"`
	Location     string `json:"location,omitempty"`
}

// Name holds RFC 7643 Section 4.1.1 user name components.
type Name struct {
	Formatted  string `json:"formatted,omitempty"`
	FamilyName string `json:"familyName,omitempty"`
	GivenName  string `json:"givenName,omitempty"`
}

// Email holds an RFC 7643 Section 4.1.2 multi-valued email attribute.
type Email struct {
	Value   string `json:"value"`
	Type    string `json:"type,omitempty"`
	Primary bool   `json:"primary,omitempty"`
}

// User represents an RFC 7643 Core User resource.
type User struct {
	Schemas     []string `json:"schemas"`
	ID          string   `json:"id,omitempty"`
	ExternalID  string   `json:"externalId,omitempty"`
	UserName    string   `json:"userName"`
	Name        *Name    `json:"name,omitempty"`
	DisplayName string   `json:"displayName,omitempty"`
	Emails      []Email  `json:"emails,omitempty"`
	Active      *bool    `json:"active,omitempty"`
	Meta        *Meta    `json:"meta,omitempty"`
}

// UnmarshalJSON decodes a SCIM User resource, accepting both JSON booleans and
// Entra-style string booleans ("True"/"False") for the active attribute.
func (u *User) UnmarshalJSON(data []byte) error {
	type userAlias User
	aux := &struct {
		Active json.RawMessage `json:"active,omitempty"`
		*userAlias
	}{
		userAlias: (*userAlias)(u),
	}
	if err := json.Unmarshal(data, aux); err != nil {
		return err
	}
	trimmed := strings.TrimSpace(string(aux.Active))
	if trimmed == "" || trimmed == "null" {
		u.Active = nil
		return nil
	}
	active, err := ParseFlexibleBool(aux.Active)
	if err != nil {
		return fmt.Errorf("parse active: %w", err)
	}
	u.Active = &active
	return nil
}

// GroupMember represents a member entry in an RFC 7643 Group resource.
type GroupMember struct {
	Value   string `json:"value"`
	Ref     string `json:"$ref,omitempty"`
	Display string `json:"display,omitempty"`
	Type    string `json:"type,omitempty"`
}

// Group represents an RFC 7643 Core Group resource.
type Group struct {
	Schemas     []string      `json:"schemas"`
	ID          string        `json:"id,omitempty"`
	ExternalID  string        `json:"externalId,omitempty"`
	DisplayName string        `json:"displayName"`
	Members     []GroupMember `json:"members"`
	Meta        *Meta         `json:"meta,omitempty"`
}

// ListResponse is the RFC 7644 Section 3.4.2 paginated list envelope.
type ListResponse struct {
	Schemas      []string `json:"schemas"`
	TotalResults int      `json:"totalResults"`
	StartIndex   int      `json:"startIndex"`
	ItemsPerPage int      `json:"itemsPerPage"`
	Resources    []any    `json:"Resources"`
}

// PatchRequest is an RFC 7644 Section 3.5.2 PATCH request envelope.
type PatchRequest struct {
	Schemas    []string         `json:"schemas"`
	Operations []PatchOperation `json:"Operations"`
}

// PatchOperation is a single operation inside a SCIM PatchOp request.
type PatchOperation struct {
	Op    string          `json:"op"`
	Path  string          `json:"path,omitempty"`
	Value json.RawMessage `json:"value,omitempty"`
}

// ServiceProviderConfig describes server SCIM 2.0 capabilities per RFC 7643 Section 5.
type ServiceProviderConfig struct {
	Schemas               []string               `json:"schemas"`
	DocumentationURI      string                 `json:"documentationUri,omitempty"`
	Patch                 SupportedConfig        `json:"patch"`
	Bulk                  BulkConfig             `json:"bulk"`
	Filter                FilterConfig           `json:"filter"`
	ChangePassword        SupportedConfig        `json:"changePassword"`
	Sort                  SupportedConfig        `json:"sort"`
	ETag                  SupportedConfig        `json:"etag"`
	AuthenticationSchemes []AuthenticationScheme `json:"authenticationSchemes"`
	Meta                  Meta                   `json:"meta"`
}

// SupportedConfig indicates whether an optional SCIM capability is supported.
type SupportedConfig struct {
	Supported bool `json:"supported"`
}

// BulkConfig describes SCIM bulk operation support.
type BulkConfig struct {
	Supported      bool `json:"supported"`
	MaxOperations  int  `json:"maxOperations"`
	MaxPayloadSize int  `json:"maxPayloadSize"`
}

// FilterConfig describes SCIM filter support.
type FilterConfig struct {
	Supported  bool `json:"supported"`
	MaxResults int  `json:"maxResults"`
}

// AuthenticationScheme describes a SCIM authentication scheme.
type AuthenticationScheme struct {
	Type        string `json:"type"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Primary     bool   `json:"primary,omitempty"`
}

// ResourceType describes a SCIM resource type per RFC 7643 Section 6.
type ResourceType struct {
	Schemas     []string `json:"schemas"`
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Endpoint    string   `json:"endpoint"`
	Description string   `json:"description,omitempty"`
	Schema      string   `json:"schema"`
	Meta        Meta     `json:"meta"`
}

// SchemaAttribute describes a single attribute in a SCIM Schema definition.
type SchemaAttribute struct {
	Name          string            `json:"name"`
	Type          string            `json:"type"`
	MultiValued   bool              `json:"multiValued"`
	Description   string            `json:"description,omitempty"`
	Required      bool              `json:"required"`
	CaseExact     bool              `json:"caseExact,omitempty"`
	Mutability    string            `json:"mutability"`
	Returned      string            `json:"returned"`
	Uniqueness    string            `json:"uniqueness,omitempty"`
	SubAttributes []SchemaAttribute `json:"subAttributes,omitempty"`
}

// Schema describes a SCIM resource schema per RFC 7643 Section 7.
type Schema struct {
	Schemas     []string          `json:"schemas"`
	ID          string            `json:"id"`
	Name        string            `json:"name"`
	Description string            `json:"description,omitempty"`
	Attributes  []SchemaAttribute `json:"attributes"`
	Meta        Meta              `json:"meta"`
}

// WriteJSON writes a SCIM JSON response with the SCIM media type and status code.
func WriteJSON(w http.ResponseWriter, statusCode int, body any) {
	w.Header().Set("Content-Type", ContentType)
	w.WriteHeader(statusCode)
	_ = json.NewEncoder(w).Encode(body)
}

// WriteError writes an RFC 7644 error response.
func WriteError(w http.ResponseWriter, statusCode int, scimType ErrorType, detail string) {
	WriteJSON(w, statusCode, ErrorResponse{
		Schemas:  []string{SchemaError},
		Status:   strconv.Itoa(statusCode),
		SCIMType: scimType,
		Detail:   detail,
	})
}

// BuildServiceProviderConfig constructs the SCIM 2.0 ServiceProviderConfig payload.
func BuildServiceProviderConfig(baseURL string) ServiceProviderConfig {
	return ServiceProviderConfig{
		Schemas:        []string{SchemaServiceProviderConfig},
		Patch:          SupportedConfig{Supported: true},
		Bulk:           BulkConfig{Supported: false, MaxOperations: 0, MaxPayloadSize: 0},
		Filter:         FilterConfig{Supported: true, MaxResults: MaxPageSize},
		ChangePassword: SupportedConfig{Supported: false},
		Sort:           SupportedConfig{Supported: false},
		ETag:           SupportedConfig{Supported: false},
		AuthenticationSchemes: []AuthenticationScheme{
			{
				Type:        "oauthbearertoken",
				Name:        "OAuth Bearer Token",
				Description: "Authentication scheme using the OAuth Bearer Token Standard",
				Primary:     true,
			},
		},
		Meta: Meta{
			ResourceType: "ServiceProviderConfig",
			Location:     joinLocation(baseURL, "/ServiceProviderConfig"),
		},
	}
}

// BuildResourceTypes returns the supported SCIM 2.0 ResourceType definitions.
func BuildResourceTypes(baseURL string) []ResourceType {
	return []ResourceType{
		{
			Schemas:     []string{SchemaResourceType},
			ID:          "User",
			Name:        "User",
			Endpoint:    "/Users",
			Description: "User Account",
			Schema:      SchemaUser,
			Meta: Meta{
				ResourceType: "ResourceType",
				Location:     joinLocation(baseURL, "/ResourceTypes/User"),
			},
		},
		{
			Schemas:     []string{SchemaResourceType},
			ID:          "Group",
			Name:        "Group",
			Endpoint:    "/Groups",
			Description: "Group",
			Schema:      SchemaGroup,
			Meta: Meta{
				ResourceType: "ResourceType",
				Location:     joinLocation(baseURL, "/ResourceTypes/Group"),
			},
		},
	}
}

// BuildSchemas returns the supported SCIM 2.0 core Schema definitions.
func BuildSchemas(baseURL string) []Schema {
	return []Schema{
		{
			Schemas:     []string{SchemaDefinition},
			ID:          SchemaUser,
			Name:        "User",
			Description: "User Account",
			Attributes: []SchemaAttribute{
				{Name: "userName", Type: "string", MultiValued: false, Required: true, CaseExact: false, Mutability: "readWrite", Returned: "default", Uniqueness: "server"},
				{
					Name: "name", Type: "complex", MultiValued: false, Required: false, Mutability: "readWrite", Returned: "default",
					SubAttributes: []SchemaAttribute{
						{Name: "formatted", Type: "string", MultiValued: false, Required: false, Mutability: "readWrite", Returned: "default"},
						{Name: "familyName", Type: "string", MultiValued: false, Required: false, Mutability: "readWrite", Returned: "default"},
						{Name: "givenName", Type: "string", MultiValued: false, Required: false, Mutability: "readWrite", Returned: "default"},
					},
				},
				{Name: "displayName", Type: "string", MultiValued: false, Required: false, Mutability: "readWrite", Returned: "default"},
				{Name: "active", Type: "boolean", MultiValued: false, Required: false, Mutability: "readWrite", Returned: "default"},
				{
					Name: "emails", Type: "complex", MultiValued: true, Required: false, Mutability: "readWrite", Returned: "default",
					SubAttributes: []SchemaAttribute{
						{Name: "value", Type: "string", MultiValued: false, Required: false, Mutability: "readWrite", Returned: "default"},
						{Name: "type", Type: "string", MultiValued: false, Required: false, Mutability: "readWrite", Returned: "default"},
						{Name: "primary", Type: "boolean", MultiValued: false, Required: false, Mutability: "readWrite", Returned: "default"},
					},
				},
			},
			Meta: Meta{
				ResourceType: "Schema",
				Location:     joinLocation(baseURL, "/Schemas/"+SchemaUser),
			},
		},
		{
			Schemas:     []string{SchemaDefinition},
			ID:          SchemaGroup,
			Name:        "Group",
			Description: "Group",
			Attributes: []SchemaAttribute{
				{Name: "displayName", Type: "string", MultiValued: false, Required: true, CaseExact: false, Mutability: "readWrite", Returned: "default", Uniqueness: "none"},
				{
					Name: "members", Type: "complex", MultiValued: true, Required: false, Mutability: "readWrite", Returned: "default",
					SubAttributes: []SchemaAttribute{
						{Name: "value", Type: "string", MultiValued: false, Required: false, Mutability: "immutable", Returned: "default"},
						{Name: "$ref", Type: "reference", MultiValued: false, Required: false, Mutability: "immutable", Returned: "default"},
						{Name: "display", Type: "string", MultiValued: false, Required: false, Mutability: "immutable", Returned: "default"},
					},
				},
			},
			Meta: Meta{
				ResourceType: "Schema",
				Location:     joinLocation(baseURL, "/Schemas/"+SchemaGroup),
			},
		},
	}
}

// UserToResource converts a persisted UserMapping to its SCIM 2.0 User resource representation.
func UserToResource(u *UserMapping, baseURL string) *User {
	active := u.Active
	res := &User{
		Schemas:     []string{SchemaUser},
		ID:          u.ID,
		ExternalID:  u.ExternalID,
		UserName:    u.UserName,
		DisplayName: u.DisplayName,
		Active:      &active,
		Meta: &Meta{
			ResourceType: "User",
			Created:      formatSCIMTime(u.CreatedAt),
			LastModified: formatSCIMTime(u.UpdatedAt),
			Location:     joinLocation(baseURL, "/Users/"+u.ID),
		},
	}
	if u.GivenName != "" || u.FamilyName != "" || u.DisplayName != "" {
		res.Name = &Name{
			Formatted:  u.EffectiveName(),
			GivenName:  u.GivenName,
			FamilyName: u.FamilyName,
		}
	}
	if email := u.EffectiveEmail(); email != "" {
		res.Emails = []Email{
			{
				Value:   email,
				Type:    "work",
				Primary: true,
			},
		}
	}
	return res
}

// GroupToResource converts a persisted GroupMapping to its SCIM 2.0 Group resource representation.
func GroupToResource(g *GroupMapping, usersByID map[string]*UserMapping, baseURL string) *Group {
	members := make([]GroupMember, 0, len(g.MemberIDs))
	for _, memberID := range g.MemberIDs {
		member := GroupMember{
			Value: memberID,
			Ref:   joinLocation(baseURL, "/Users/"+memberID),
			Type:  "User",
		}
		if u, ok := usersByID[memberID]; ok {
			member.Display = u.EffectiveName()
		}
		members = append(members, member)
	}

	return &Group{
		Schemas:     []string{SchemaGroup},
		ID:          g.ID,
		ExternalID:  g.ExternalID,
		DisplayName: g.DisplayName,
		Members:     members,
		Meta: &Meta{
			ResourceType: "Group",
			Created:      formatSCIMTime(g.CreatedAt),
			LastModified: formatSCIMTime(g.UpdatedAt),
			Location:     joinLocation(baseURL, "/Groups/"+g.ID),
		},
	}
}

// ExtractPrimaryEmail picks the primary or work email from a SCIM User payload,
// falling back to userName when emails are omitted.
func ExtractPrimaryEmail(req *User) string {
	if req == nil {
		return ""
	}
	for _, e := range req.Emails {
		if e.Primary && strings.TrimSpace(e.Value) != "" {
			return strings.TrimSpace(e.Value)
		}
	}
	for _, e := range req.Emails {
		if strings.EqualFold(e.Type, "work") && strings.TrimSpace(e.Value) != "" {
			return strings.TrimSpace(e.Value)
		}
	}
	for _, e := range req.Emails {
		if strings.TrimSpace(e.Value) != "" {
			return strings.TrimSpace(e.Value)
		}
	}
	return strings.TrimSpace(req.UserName)
}

// ParseFlexibleBool parses a JSON boolean or Entra-style string boolean ("True"/"False").
func ParseFlexibleBool(raw json.RawMessage) (bool, error) {
	var b bool
	if err := json.Unmarshal(raw, &b); err == nil {
		return b, nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		switch strings.ToLower(strings.TrimSpace(s)) {
		case "true":
			return true, nil
		case "false":
			return false, nil
		}
	}
	return false, fmt.Errorf("expected boolean value")
}

func formatSCIMTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func joinLocation(baseURL, suffix string) string {
	if baseURL == "" {
		return suffix
	}
	return strings.TrimRight(baseURL, "/") + suffix
}
