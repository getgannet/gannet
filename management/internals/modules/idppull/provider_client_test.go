package idppull

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func verifyRS256JWT(t *testing.T, jwtToken string, pubKey *rsa.PublicKey) (map[string]any, map[string]any) {
	t.Helper()
	parts := strings.Split(jwtToken, ".")
	require.Len(t, parts, 3, "JWT must have 3 dot-separated segments")

	signingInput := parts[0] + "." + parts[1]
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	require.NoError(t, err)

	digest := sha256.Sum256([]byte(signingInput))
	require.NoError(t, rsa.VerifyPKCS1v15(pubKey, crypto.SHA256, digest[:], sig), "RS256 JWT signature must verify")

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	require.NoError(t, err)
	claimsBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)

	var header, claims map[string]any
	require.NoError(t, json.Unmarshal(headerBytes, &header))
	require.NoError(t, json.Unmarshal(claimsBytes, &claims))
	return header, claims
}

func TestProviderClient_FetchGoogle_PaginationAndJWT(t *testing.T) {
	saJSON, privKey := generateTestServiceAccountJSON(t, "gannet-sync@proj.iam.gserviceaccount.com", 2048)
	fixedNow := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)

	var skippedGroupQueried atomic.Bool
	var tokenExchanges atomic.Int32

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			require.Equal(t, http.MethodPost, r.Method)
			require.NoError(t, r.ParseForm())
			assert.Equal(t, googleJWTGrantType, r.Form.Get("grant_type"))

			header, claims := verifyRS256JWT(t, r.Form.Get("assertion"), &privKey.PublicKey)
			assert.Equal(t, "RS256", header["alg"])
			assert.Equal(t, "JWT", header["typ"])
			assert.Equal(t, "test-kid-1", header["kid"])
			assert.Equal(t, "gannet-sync@proj.iam.gserviceaccount.com", claims["iss"])
			assert.Equal(t, googleOAuthEndpoint, claims["aud"])
			assert.Equal(t, float64(fixedNow.Unix()), claims["iat"])
			assert.Equal(t, float64(fixedNow.Add(time.Hour).Unix()), claims["exp"])
			assert.Contains(t, claims["scope"], "admin.directory.user.readonly")
			assert.Contains(t, claims["scope"], "admin.directory.group.readonly")

			tokenExchanges.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "google-access-token-123",
				"token_type":   "Bearer",
				"expires_in":   3600,
			})

		case "/admin/directory/v1/users":
			assert.Equal(t, "Bearer google-access-token-123", r.Header.Get("Authorization"))
			assert.Equal(t, "C01234567", r.URL.Query().Get("customer"))
			switch r.URL.Query().Get("pageToken") {
			case "":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"users": []map[string]any{
						{
							"id":           "g-u1",
							"primaryEmail": "alice@example.com",
							"name":         map[string]string{"fullName": "Alice Smith"},
							"suspended":    false,
						},
					},
					"nextPageToken": "u-page-2",
				})
			case "u-page-2":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"users": []map[string]any{
						{
							"id":           "g-u2",
							"primaryEmail": "bob@example.com",
							"name":         map[string]string{"givenName": "Bob", "familyName": "Jones"},
							"suspended":    true,
						},
					},
				})
			default:
				http.Error(w, "unexpected pageToken", http.StatusBadRequest)
			}

		case "/admin/directory/v1/groups":
			assert.Equal(t, "Bearer google-access-token-123", r.Header.Get("Authorization"))
			assert.Equal(t, "C01234567", r.URL.Query().Get("customer"))
			switch r.URL.Query().Get("pageToken") {
			case "":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"groups": []map[string]any{
						{"id": "g-g1", "name": "NB-Engineering", "email": "eng@example.com"},
					},
					"nextPageToken": "g-page-2",
				})
			case "g-page-2":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"groups": []map[string]any{
						{"id": "g-g2", "name": "Unrelated-Group", "email": "other@example.com"},
					},
				})
			}

		case "/admin/directory/v1/groups/g-g1/members":
			assert.Equal(t, "Bearer google-access-token-123", r.Header.Get("Authorization"))
			assert.Equal(t, "true", r.URL.Query().Get("includeDerivedMembership"))
			switch r.URL.Query().Get("pageToken") {
			case "":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"members": []map[string]any{
						{"id": "g-u1", "email": "alice@example.com", "type": "USER"},
						{"id": "nested-group", "type": "GROUP"},
					},
					"nextPageToken": "m-page-2",
				})
			case "m-page-2":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"members": []map[string]any{
						{"id": "", "email": "bob@example.com", "type": "USER"},
					},
				})
			}

		case "/admin/directory/v1/groups/g-g2/members":
			skippedGroupQueried.Store(true)
			_ = json.NewEncoder(w).Encode(map[string]any{"members": []any{}})

		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	client := NewProviderClient(ProviderClientOptions{
		HTTPClient: srv.Client(),
		Now:        func() time.Time { return fixedNow },
		TestEndpoints: &TestEndpoints{
			GoogleTokenURL:         srv.URL + "/token",
			GoogleDirectoryBaseURL: srv.URL + "/admin/directory/v1",
		},
	})

	snap, err := client.FetchGoogle(context.Background(), GoogleFetchConfig{
		CustomerID:        "C01234567",
		ServiceAccountKey: saJSON,
		GroupPrefixes:     []string{"NB-"},
	})
	require.NoError(t, err)
	assert.Equal(t, int32(1), tokenExchanges.Load())
	assert.False(t, skippedGroupQueried.Load(), "member list should not be fetched for groups matching neither prefix")

	require.Len(t, snap.Users, 2)
	assert.Equal(t, RemoteUser{ExternalID: "g-u1", Email: "alice@example.com", Name: "Alice Smith", Active: true}, snap.Users[0])
	assert.Equal(t, RemoteUser{ExternalID: "g-u2", Email: "bob@example.com", Name: "Bob Jones", Active: false}, snap.Users[1])

	require.Len(t, snap.Groups, 2)
	assert.Equal(t, "NB-Engineering", snap.Groups[0].Name)
	assert.Equal(t, []string{"g-u1", "g-u2"}, snap.Groups[0].MemberExternalIDs)
	assert.Empty(t, snap.Groups[1].MemberExternalIDs)
}

func TestProviderClient_FetchGoogle_PaginationLimitAndRedirectRefusal(t *testing.T) {
	saJSON, _ := generateTestServiceAccountJSON(t, "gannet-sync@proj.iam.gserviceaccount.com", 2048)

	t.Run("pagination limit returns error", func(t *testing.T) {
		var pageNum atomic.Int32
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/token" {
				_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "tok"})
				return
			}
			n := pageNum.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"users":         []map[string]any{{"id": "u", "primaryEmail": "u@example.com"}},
				"nextPageToken": "next-" + string(rune('a'+n)),
			})
		}))
		t.Cleanup(srv.Close)

		client := NewProviderClient(ProviderClientOptions{
			HTTPClient: srv.Client(),
			MaxPages:   2,
			TestEndpoints: &TestEndpoints{
				GoogleTokenURL:         srv.URL + "/token",
				GoogleDirectoryBaseURL: srv.URL + "/admin/directory/v1",
			},
		})

		_, err := client.FetchGoogle(context.Background(), GoogleFetchConfig{
			CustomerID:        "C01234567",
			ServiceAccountKey: saJSON,
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "exceeded maximum")
	})

	t.Run("redirects are refused", func(t *testing.T) {
		var redirectTargetHit atomic.Bool
		target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			redirectTargetHit.Store(true)
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "evil"})
		}))
		t.Cleanup(target.Close)

		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL+"/steal", http.StatusFound)
		}))
		t.Cleanup(srv.Close)

		client := NewProviderClient(ProviderClientOptions{
			HTTPClient: srv.Client(),
			TestEndpoints: &TestEndpoints{
				GoogleTokenURL:         srv.URL + "/token",
				GoogleDirectoryBaseURL: srv.URL + "/admin/directory/v1",
			},
		})

		_, err := client.FetchGoogle(context.Background(), GoogleFetchConfig{
			CustomerID:        "C01234567",
			ServiceAccountKey: saJSON,
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "redirect")
		assert.False(t, redirectTargetHit.Load(), "redirect target must never be contacted")
	})

	t.Run("response body cap enforced", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(strings.Repeat("x", 2048)))
		}))
		t.Cleanup(srv.Close)

		client := NewProviderClient(ProviderClientOptions{
			HTTPClient:       srv.Client(),
			MaxResponseBytes: 512,
			TestEndpoints: &TestEndpoints{
				GoogleTokenURL:         srv.URL + "/token",
				GoogleDirectoryBaseURL: srv.URL + "/admin/directory/v1",
			},
		})

		_, err := client.FetchGoogle(context.Background(), GoogleFetchConfig{
			CustomerID:        "C01234567",
			ServiceAccountKey: saJSON,
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "exceeded maximum size")
	})

	t.Run("non-2xx status checked before reading oversized body", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(strings.Repeat("e", 4096)))
		}))
		t.Cleanup(srv.Close)

		client := NewProviderClient(ProviderClientOptions{
			HTTPClient:       srv.Client(),
			MaxResponseBytes: 128,
			TestEndpoints: &TestEndpoints{
				GoogleTokenURL:         srv.URL + "/token",
				GoogleDirectoryBaseURL: srv.URL + "/admin/directory/v1",
			},
		})

		_, err := client.FetchGoogle(context.Background(), GoogleFetchConfig{
			CustomerID:        "C01234567",
			ServiceAccountKey: saJSON,
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "status 500", "status code error must be returned without hitting body cap")
		assert.NotContains(t, err.Error(), "exceeded maximum size")
	})

	t.Run("malicious token_uri in service account JSON is ignored", func(t *testing.T) {
		var evilHit atomic.Bool
		evilSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			evilHit.Store(true)
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "evil"})
		}))
		t.Cleanup(evilSrv.Close)

		// Inject an attacker-controlled token_uri into the service account JSON.
		var rawMap map[string]string
		require.NoError(t, json.Unmarshal([]byte(saJSON), &rawMap))
		rawMap["token_uri"] = evilSrv.URL + "/steal"
		injectedJSON, err := json.Marshal(rawMap)
		require.NoError(t, err)

		var legitTokenHit atomic.Bool
		legitSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/token":
				legitTokenHit.Store(true)
				_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "legit-tok"})
			case "/admin/directory/v1/users":
				_ = json.NewEncoder(w).Encode(map[string]any{"users": []any{}})
			case "/admin/directory/v1/groups":
				_ = json.NewEncoder(w).Encode(map[string]any{"groups": []any{}})
			default:
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(legitSrv.Close)

		client := NewProviderClient(ProviderClientOptions{
			HTTPClient: legitSrv.Client(),
			TestEndpoints: &TestEndpoints{
				GoogleTokenURL:         legitSrv.URL + "/token",
				GoogleDirectoryBaseURL: legitSrv.URL + "/admin/directory/v1",
			},
		})

		_, err = client.FetchGoogle(context.Background(), GoogleFetchConfig{
			CustomerID:        "C01234567",
			ServiceAccountKey: string(injectedJSON),
		})
		require.NoError(t, err)
		assert.True(t, legitTokenHit.Load(), "configured OAuth endpoint must be used")
		assert.False(t, evilHit.Load(), "attacker token_uri from service account JSON must never be contacted")
	})
}

func TestProviderClient_FetchAzure_PaginationAndNextLinkValidation(t *testing.T) {
	t.Run("paginated users groups and members", func(t *testing.T) {
		var srv *httptest.Server
		srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/tenant-123/oauth2/v2.0/token":
				require.Equal(t, http.MethodPost, r.Method)
				require.NoError(t, r.ParseForm())
				assert.Equal(t, "client-id-1", r.Form.Get("client_id"))
				assert.Equal(t, "secret-xyz", r.Form.Get("client_secret"))
				assert.Equal(t, "client_credentials", r.Form.Get("grant_type"))
				assert.Equal(t, azureComGraphScope, r.Form.Get("scope"))
				_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "azure-tok-1"})

			case "/v1.0/users":
				assert.Equal(t, "Bearer azure-tok-1", r.Header.Get("Authorization"))
				if r.URL.Query().Get("page") == "" {
					enabled := true
					_ = json.NewEncoder(w).Encode(map[string]any{
						"value": []map[string]any{
							{
								"id":                "az-u1",
								"displayName":       "Carol King",
								"mail":              "carol@contoso.com",
								"userPrincipalName": "carol_upn@contoso.onmicrosoft.com",
								"accountEnabled":    enabled,
							},
						},
						"@odata.nextLink": srv.URL + "/v1.0/users?page=2",
					})
				} else {
					disabled := false
					_ = json.NewEncoder(w).Encode(map[string]any{
						"value": []map[string]any{
							{
								"id":                "az-u2",
								"displayName":       "",
								"mail":              "",
								"userPrincipalName": "dave@contoso.com",
								"accountEnabled":    disabled,
							},
						},
					})
				}

			case "/v1.0/groups":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"value": []map[string]any{
						{"id": "az-g1", "displayName": "Net-Ops"},
					},
				})

			case "/v1.0/groups/az-g1/transitiveMembers":
				if r.URL.Query().Get("page") == "" {
					assert.Equal(t, "id", r.URL.Query().Get("$select"))
					assert.Equal(t, azureGraphPageSize, r.URL.Query().Get("$top"))
					_ = json.NewEncoder(w).Encode(map[string]any{
						"value": []map[string]any{
							{"@odata.type": "#microsoft.graph.user", "id": "az-u1"},
							{"@odata.type": "#microsoft.graph.group", "id": "nested-g"},
						},
						"@odata.nextLink": srv.URL + "/v1.0/groups/az-g1/transitiveMembers?page=2",
					})
				} else {
					_ = json.NewEncoder(w).Encode(map[string]any{
						"value": []map[string]any{
							{"@odata.type": "#microsoft.graph.user", "id": "az-u2"},
						},
					})
				}

			default:
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(srv.Close)

		client := NewProviderClient(ProviderClientOptions{
			HTTPClient: srv.Client(),
			TestEndpoints: &TestEndpoints{
				AzureTokenBaseURL: srv.URL,
				AzureGraphBaseURL: srv.URL,
			},
		})

		snap, err := client.FetchAzure(context.Background(), AzureFetchConfig{
			TenantID:     "tenant-123",
			ClientID:     "client-id-1",
			ClientSecret: "secret-xyz",
			Host:         AzureHostMicrosoftCom,
		})
		require.NoError(t, err)
		require.Len(t, snap.Users, 2)
		assert.Equal(t, RemoteUser{ExternalID: "az-u1", Email: "carol@contoso.com", Name: "Carol King", Active: true}, snap.Users[0])
		assert.Equal(t, RemoteUser{ExternalID: "az-u2", Email: "dave@contoso.com", Name: "dave@contoso.com", Active: false}, snap.Users[1])
		require.Len(t, snap.Groups, 1)
		assert.Equal(t, []string{"az-u1", "az-u2"}, snap.Groups[0].MemberExternalIDs)
	})

	t.Run("evil nextLink host is rejected without request", func(t *testing.T) {
		var evilHit atomic.Bool
		evilSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			evilHit.Store(true)
			_ = json.NewEncoder(w).Encode(map[string]any{"value": []any{}})
		}))
		t.Cleanup(evilSrv.Close)

		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/token") {
				_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "azure-tok-1"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"value":           []any{},
				"@odata.nextLink": evilSrv.URL + "/v1.0/users?steal=1",
			})
		}))
		t.Cleanup(srv.Close)

		client := NewProviderClient(ProviderClientOptions{
			HTTPClient: srv.Client(),
			TestEndpoints: &TestEndpoints{
				AzureTokenBaseURL: srv.URL,
				AzureGraphBaseURL: srv.URL,
			},
		})

		_, err := client.FetchAzure(context.Background(), AzureFetchConfig{
			TenantID:     "tenant-123",
			ClientID:     "client-id-1",
			ClientSecret: "secret-xyz",
			Host:         AzureHostMicrosoftCom,
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "disallowed provider host")
		assert.False(t, evilHit.Load(), "disallowed nextLink host must never be contacted")
	})

	t.Run("pagination limit returns error", func(t *testing.T) {
		var pageNum atomic.Int32
		var srv *httptest.Server
		srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/token") {
				_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "azure-tok-1"})
				return
			}
			n := pageNum.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"value":           []any{},
				"@odata.nextLink": srv.URL + "/v1.0/users?page=" + string(rune('a'+n)),
			})
		}))
		t.Cleanup(srv.Close)

		client := NewProviderClient(ProviderClientOptions{
			HTTPClient: srv.Client(),
			MaxPages:   2,
			TestEndpoints: &TestEndpoints{
				AzureTokenBaseURL: srv.URL,
				AzureGraphBaseURL: srv.URL,
			},
		})

		_, err := client.FetchAzure(context.Background(), AzureFetchConfig{
			TenantID:     "tenant-123",
			ClientID:     "client-id-1",
			ClientSecret: "secret-xyz",
			Host:         AzureHostMicrosoftUS,
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "exceeded maximum")
	})

	t.Run("redirect refused", func(t *testing.T) {
		var targetHit atomic.Bool
		target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			targetHit.Store(true)
			_ = json.NewEncoder(w).Encode(map[string]any{"value": []any{}})
		}))
		t.Cleanup(target.Close)

		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/token") {
				_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "azure-tok-1"})
				return
			}
			http.Redirect(w, r, target.URL+"/v1.0/users", http.StatusFound)
		}))
		t.Cleanup(srv.Close)

		client := NewProviderClient(ProviderClientOptions{
			HTTPClient: srv.Client(),
			TestEndpoints: &TestEndpoints{
				AzureTokenBaseURL: srv.URL,
				AzureGraphBaseURL: srv.URL,
			},
		})

		_, err := client.FetchAzure(context.Background(), AzureFetchConfig{
			TenantID:     "tenant-123",
			ClientID:     "client-id-1",
			ClientSecret: "secret-xyz",
			Host:         AzureHostMicrosoftCom,
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "redirect")
		assert.False(t, targetHit.Load())
	})

	t.Run("initial nextURL self-cycle detected immediately on page 1", func(t *testing.T) {
		var userReqs atomic.Int32
		var srv *httptest.Server
		srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/token") {
				_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "azure-tok-1"})
				return
			}
			userReqs.Add(1)
			// Echo back the exact initial URL as @odata.nextLink.
			_ = json.NewEncoder(w).Encode(map[string]any{
				"value":           []any{},
				"@odata.nextLink": srv.URL + r.URL.RequestURI(),
			})
		}))
		t.Cleanup(srv.Close)

		client := NewProviderClient(ProviderClientOptions{
			HTTPClient: srv.Client(),
			MaxPages:   10,
			TestEndpoints: &TestEndpoints{
				AzureTokenBaseURL: srv.URL,
				AzureGraphBaseURL: srv.URL,
			},
		})

		_, err := client.FetchAzure(context.Background(), AzureFetchConfig{
			TenantID:     "tenant-123",
			ClientID:     "client-id-1",
			ClientSecret: "secret-xyz",
			Host:         AzureHostMicrosoftCom,
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "pagination cycle detected")
		assert.Equal(t, int32(1), userReqs.Load(), "self-cycle must abort after the first page without refetching")
	})
}

func TestProviderClient_ConcurrentGroupMemberFetchingBounded(t *testing.T) {
	const totalGroups = 12

	var inFlight atomic.Int32
	var maxInFlight atomic.Int32

	recordConcurrency := func() func() {
		cur := inFlight.Add(1)
		for {
			prev := maxInFlight.Load()
			if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
				break
			}
		}
		return func() { inFlight.Add(-1) }
	}

	groupPayload := make([]map[string]any, 0, totalGroups)
	for i := 0; i < totalGroups; i++ {
		id := "g-" + string(rune('a'+i))
		groupPayload = append(groupPayload, map[string]any{"id": id, "displayName": "Team-" + id})
	}

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/token"):
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "tok"})
		case r.URL.Path == "/v1.0/users":
			_ = json.NewEncoder(w).Encode(map[string]any{"value": []any{}})
		case r.URL.Path == "/v1.0/groups":
			_ = json.NewEncoder(w).Encode(map[string]any{"value": groupPayload})
		case strings.HasPrefix(r.URL.Path, "/v1.0/groups/") && strings.HasSuffix(r.URL.Path, "/transitiveMembers"):
			done := recordConcurrency()
			defer done()
			time.Sleep(15 * time.Millisecond)
			parts := strings.Split(r.URL.Path, "/")
			gid := parts[3]
			_ = json.NewEncoder(w).Encode(map[string]any{
				"value": []map[string]any{
					{"@odata.type": "#microsoft.graph.user", "id": "user-of-" + gid},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	client := NewProviderClient(ProviderClientOptions{
		HTTPClient: srv.Client(),
		TestEndpoints: &TestEndpoints{
			AzureTokenBaseURL: srv.URL,
			AzureGraphBaseURL: srv.URL,
		},
	})

	snap, err := client.FetchAzure(context.Background(), AzureFetchConfig{
		TenantID:     "tenant-123",
		ClientID:     "client-1",
		ClientSecret: "secret-1",
		Host:         AzureHostMicrosoftCom,
	})
	require.NoError(t, err)
	require.Len(t, snap.Groups, totalGroups)
	assert.LessOrEqual(t, maxInFlight.Load(), int32(defaultGroupMemberConcurrency), "group member fetch concurrency must be bounded")
	assert.Greater(t, maxInFlight.Load(), int32(1), "group members should be fetched concurrently")

	for _, g := range snap.Groups {
		assert.Equal(t, []string{"user-of-" + g.ExternalID}, g.MemberExternalIDs)
	}
}
