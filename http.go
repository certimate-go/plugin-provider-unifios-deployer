package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type apiClient struct {
	base *url.URL
	http *http.Client
}

func newAPIClient(serverURL string, allowHTTP, insecure bool) (*apiClient, error) {
	base, err := url.Parse(strings.TrimSpace(serverURL))
	if err != nil || base.Hostname() == "" || base.User != nil || base.RawQuery != "" || base.Fragment != "" ||
		(base.Scheme != "https" && !(allowHTTP && base.Scheme == "http")) {
		return nil, fmt.Errorf("invalid server URL")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: insecure}
	return &apiClient{
		base: base,
		http: &http.Client{
			Transport: transport,
			Timeout:   45 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

type apiResponse struct {
	status  int
	header  http.Header
	cookies []*http.Cookie
	body    []byte
}

func (c *apiClient) request(ctx context.Context, method, route string, body io.Reader, headers http.Header) (apiResponse, error) {
	request, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(c.base.String(), "/")+route, body)
	if err != nil {
		return apiResponse{}, fmt.Errorf("could not build the API request")
	}
	if headers != nil {
		request.Header = headers.Clone()
	}
	response, err := c.http.Do(request)
	if err != nil {
		if ctx.Err() != nil {
			return apiResponse{}, ctx.Err()
		}
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return apiResponse{}, io.EOF
		}
		return apiResponse{}, fmt.Errorf("request to server failed")
	}
	defer response.Body.Close()
	const maxResponseBytes = 4 << 20
	data, err := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes+1))
	if err != nil || len(data) > maxResponseBytes {
		return apiResponse{}, fmt.Errorf("invalid response body")
	}
	return apiResponse{status: response.StatusCode, header: response.Header, cookies: response.Cookies(), body: data}, nil
}

func (r apiResponse) checkStatus(operation string) error {
	if r.status < 200 || r.status >= 300 {
		return fmt.Errorf("%s failed (HTTP %d)", operation, r.status)
	}
	return nil
}

func (r apiResponse) cookie(name string) *http.Cookie {
	for _, cookie := range r.cookies {
		if cookie.Name == name && cookie.Value != "" {
			return cookie
		}
	}
	return nil
}
