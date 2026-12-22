// SPDX-License-Identifier: MPL-2.0

package http

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/httpx"
)

// GraphQLError models a GraphQL error item.
type GraphQLError struct {
	Message string `json:"message"`
}

// GraphQLResponse captures data + errors returned by a GraphQL server.
type GraphQLResponse struct {
	Data   json.RawMessage `json:"data"`
	Errors []GraphQLError  `json:"errors,omitempty"`
}

// GraphQLClient executes queries and mutations over httpx.Client.
type GraphQLClient struct {
	client *httpx.Client
	url    string
}

// NewGraphQLClient constructs a GraphQLClient targeting url.
func NewGraphQLClient(client *httpx.Client, url string) *GraphQLClient {
	return &GraphQLClient{client: client, url: url}
}

// Execute runs a GraphQL query/mutation with optional variables and operationName.
func (g *GraphQLClient) Execute(ctx context.Context, query string, operationName string, variables map[string]any) (GraphQLResponse, error) {
	payload, err := json.Marshal(map[string]any{
		"query":         query,
		"operationName": operationName,
		"variables":     variables,
	})
	if err != nil {
		return GraphQLResponse{}, err
	}
	resp, err := g.client.Do(ctx, http.MethodPost, g.url, map[string]string{
		"Content-Type": "application/json",
		"Accept":       "application/json",
	}, payload)
	if err != nil {
		return GraphQLResponse{}, err
	}

	var out GraphQLResponse
	if err := json.Unmarshal(resp.Body, &out); err != nil {
		return GraphQLResponse{}, errs.Wrap(errs.KindInternal, "graphql.decode_failed", "decode GraphQL JSON", err)
	}
	if len(out.Errors) > 0 {
		msgs := make([]string, len(out.Errors))
		for i, e := range out.Errors {
			msgs[i] = e.Message
		}
		return out, errs.New(errs.KindBadRequest, "graphql.errors", fmt.Sprintf("graphql errors: %s", strings.Join(msgs, "; ")))
	}
	return out, nil
}
