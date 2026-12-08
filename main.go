package main

import (
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"

	"github.com/certimate-go/certimate/pkg/plugin"
	githubplugin "github.com/hashicorp/go-plugin"
)

const providerType = "unifios"

type deployer struct{ plugin.NoopFinalizer }

//go:embed schema
var schemas embed.FS

func main() {
	githubplugin.Serve(plugin.ServeConfig(&deployer{}))
}

func (*deployer) GetMetadata(context.Context) (*plugin.Metadata, error) {
	const name = "plugin." + providerType + ".displayName"
	return &plugin.Metadata{
		ProviderType: providerType, AccessProviderType: providerType, ProtocolVersion: plugin.ProtocolVersion,
		Capability: plugin.CapabilityDeploy, Category: "other", DisplayNameKey: name, AccessDisplayNameKey: name,
	}, nil
}

func (*deployer) GetConfigSchema(context.Context) (*plugin.ConfigSchema, error) {
	access, err := plugin.LoadAccessSchema(schemas)
	if err != nil {
		return nil, err
	}
	config, err := plugin.LoadProviderSchema(schemas)
	if err != nil {
		return nil, err
	}
	i18n, err := plugin.LoadI18n(schemas)
	if err != nil {
		return nil, err
	}
	return &plugin.ConfigSchema{AccessSchemaJSON: access, ProviderSchemaJSON: config, I18n: i18n}, nil
}

func (*deployer) Process(ctx context.Context, req *plugin.Request, logger *slog.Logger) (*plugin.Result, error) {
	if req == nil || req.Deploy == nil ||
		strings.TrimSpace(req.Deploy.CertificatePEM) == "" || strings.TrimSpace(req.Deploy.PrivateKeyPEM) == "" {
		return nil, fmt.Errorf("a certificate chain and private key are required")
	}
	var access accessConfig
	if err := json.Unmarshal([]byte(req.AccessConfigJSON), &access); err != nil {
		return nil, fmt.Errorf("invalid access configuration")
	}
	var options deployConfig
	if raw := strings.TrimSpace(req.ExtendedConfigJSON); raw != "" {
		if err := json.Unmarshal([]byte(raw), &options); err != nil {
			return nil, fmt.Errorf("invalid deployment configuration")
		}
	}
	if err := deploy(ctx, access, options, req.Deploy.CertificatePEM, req.Deploy.PrivateKeyPEM, logger); err != nil {
		return nil, err
	}
	return &plugin.Result{Deploy: &plugin.DeployResult{}}, nil
}
