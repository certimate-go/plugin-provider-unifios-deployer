package main

import (
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
)

type accessConfig struct {
	ServerURL string `json:"serverUrl"`
	Username  string `json:"username"`
	Password  string `json:"password"`
	Insecure  bool   `json:"allowInsecureConnections"`
}

type deployConfig struct{}

type certificateEntry struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Fingerprint string `json:"fingerprint"`
	Active      *bool  `json:"active"`
}

type uniFiAPI struct {
	*apiClient
	headers http.Header
}

const certificatesRoute = "/api/userCertificates"

func deploy(ctx context.Context, access accessConfig, _ deployConfig, cert, key string, logger *slog.Logger) error {
	if access.Username == "" || access.Password == "" {
		return fmt.Errorf("username and password are required")
	}
	pair, err := tls.X509KeyPair([]byte(cert), []byte(key))
	if err != nil {
		return fmt.Errorf("invalid certificate chain or private key")
	}
	client, err := newAPIClient(access.ServerURL, false, access.Insecure)
	if err != nil {
		return err
	}
	defer client.http.CloseIdleConnections()
	api := &uniFiAPI{apiClient: client, headers: http.Header{"Content-Type": {"application/json"}}}
	if err := api.login(ctx, access.Username, access.Password); err != nil {
		return err
	}

	// The API fingerprints DER with SHA-1. Match it only to recover an existing upload.
	leaf := pair.Certificate[0]
	parsed, err := x509.ParseCertificate(leaf)
	if err != nil {
		return fmt.Errorf("invalid leaf certificate")
	}
	label := parsed.Subject.CommonName
	if label == "" {
		switch {
		case len(parsed.DNSNames) > 0:
			label = parsed.DNSNames[0]
		case len(parsed.IPAddresses) > 0:
			label = parsed.IPAddresses[0].String()
		default:
			label = client.base.Hostname()
		}
	}
	identity := sha256.Sum256([]byte(label + ":" + parsed.PublicKeyAlgorithm.String()))
	version := sha256.Sum256(leaf)
	ownedPrefix := fmt.Sprintf("Certimate-%x-", identity[:6])
	name := fmt.Sprintf("%s%x", ownedPrefix, version[:8])
	previous, oldErr := api.list(ctx)
	id, err := api.upload(ctx, name, cert, key, leaf)
	if err != nil {
		return err
	}
	status, err := client.request(ctx, http.MethodPut, certificatesRoute+"/"+url.PathEscape(id)+"/status",
		strings.NewReader(`{"active":true}`), api.headers)
	if err != nil {
		return fmt.Errorf("activate UniFi OS certificate: %w", err)
	}
	if err := status.checkStatus("activate UniFi OS certificate"); err != nil {
		return err
	}
	if oldErr == nil {
		api.retirePrevious(ctx, previous, id, ownedPrefix, logger)
	} else if logger != nil {
		logger.Warn("could not check previous UniFi OS certificates for cleanup")
	}
	return nil
}

func (c *uniFiAPI) login(ctx context.Context, username, password string) error {
	body, _ := json.Marshal(map[string]any{"username": username, "password": password, "token": "", "rememberMe": false})
	response, err := c.request(ctx, http.MethodPost, "/api/auth/login", bytes.NewReader(body), c.headers)
	if err != nil {
		return fmt.Errorf("log in to UniFi OS: %w", err)
	}
	if err := response.checkStatus("log in to UniFi OS"); err != nil {
		return err
	}
	token := response.cookie("TOKEN")
	if token == nil {
		return fmt.Errorf("UniFi OS did not return a session cookie")
	}
	segments := strings.Split(token.Value, ".")
	if len(segments) != 3 {
		return fmt.Errorf("UniFi OS returned an invalid session token")
	}
	payload, err := base64.RawURLEncoding.DecodeString(segments[1])
	var claims struct {
		CSRFToken string `json:"csrfToken"`
	}
	if err != nil || json.Unmarshal(payload, &claims) != nil || claims.CSRFToken == "" {
		return fmt.Errorf("UniFi OS did not return a session CSRF token")
	}
	c.headers.Set("Cookie", (&http.Cookie{Name: token.Name, Value: token.Value}).String())
	c.headers.Set("X-CSRF-Token", claims.CSRFToken)
	return nil
}

func (c *uniFiAPI) list(ctx context.Context) ([]certificateEntry, error) {
	response, err := c.request(ctx, http.MethodGet, certificatesRoute, nil, c.headers)
	if err != nil {
		return nil, fmt.Errorf("list UniFi OS certificates: %w", err)
	}
	if err := response.checkStatus("list UniFi OS certificates"); err != nil {
		return nil, err
	}
	var certificates []certificateEntry
	if err := json.Unmarshal(response.body, &certificates); err != nil {
		return nil, fmt.Errorf("invalid UniFi OS certificate list")
	}
	return certificates, nil
}

func (c *uniFiAPI) upload(ctx context.Context, name, cert, key string, leaf []byte) (string, error) {
	body, _ := json.Marshal(map[string]string{"name": name, "cert": cert, "key": key})
	response, err := c.request(ctx, http.MethodPost, certificatesRoute, bytes.NewReader(body), c.headers)
	if err != nil {
		return "", fmt.Errorf("upload UniFi OS certificate: %w", err)
	}
	if response.status == http.StatusBadRequest && bytes.Contains(response.body, []byte(`"USER_CERTIFICATE_DUPLICATE"`)) {
		certificates, err := c.list(ctx)
		if err != nil {
			return "", err
		}
		fingerprint := sha1.Sum(leaf)
		expected := hex.EncodeToString(fingerprint[:])
		for _, entry := range certificates {
			if entry.ID != "" && strings.EqualFold(strings.ReplaceAll(entry.Fingerprint, ":", ""), expected) {
				return entry.ID, nil
			}
		}
		return "", fmt.Errorf("UniFi OS reported a duplicate but returned no matching certificate fingerprint")
	}
	if err := response.checkStatus("upload UniFi OS certificate"); err != nil {
		return "", err
	}
	var uploaded certificateEntry
	if err := json.Unmarshal(response.body, &uploaded); err != nil || uploaded.ID == "" {
		return "", fmt.Errorf("UniFi OS did not return the uploaded certificate ID")
	}
	return uploaded.ID, nil
}

func (c *uniFiAPI) retirePrevious(ctx context.Context, previous []certificateEntry, id, prefix string, logger *slog.Logger) {
	eligible := make(map[string]struct{})
	for _, entry := range previous {
		version, hasPrefix := strings.CutPrefix(entry.Name, prefix)
		if entry.ID != "" && entry.ID != id && hasPrefix && len(version) == 16 {
			if _, err := hex.DecodeString(version); err == nil {
				eligible[entry.ID] = struct{}{}
			}
		}
	}
	if len(eligible) == 0 {
		return
	}
	current, err := c.list(ctx)
	if err != nil {
		if logger != nil {
			logger.Warn("could not check inactive UniFi OS certificates for cleanup")
		}
		return
	}
	for _, entry := range current {
		if _, ok := eligible[entry.ID]; !ok || entry.Active == nil || *entry.Active {
			continue
		}
		response, err := c.request(ctx, http.MethodDelete, certificatesRoute+"/"+url.PathEscape(entry.ID), nil, c.headers)
		if (err != nil || response.status < 200 || response.status >= 300) && logger != nil {
			logger.Warn("could not remove an inactive Certimate certificate from UniFi OS")
		}
	}
}
