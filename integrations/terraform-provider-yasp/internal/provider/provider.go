// Package provider implements the yasp Terraform/OpenTofu provider: monitors and
// components as code, through yasp's REST API v1.
package provider

import (
	"context"
	"os"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var _ provider.Provider = (*yaspProvider)(nil)

// New returns a provider factory.
func New(version string) func() provider.Provider {
	return func() provider.Provider { return &yaspProvider{version: version} }
}

type yaspProvider struct {
	version string
}

type providerModel struct {
	URL   types.String `tfsdk:"url"`
	Token types.String `tfsdk:"token"`
}

func (p *yaspProvider) Metadata(_ context.Context, _ provider.MetadataRequest, resp *provider.MetadataResponse) {
	resp.TypeName = "yasp"
	resp.Version = p.version
}

func (p *yaspProvider) Schema(_ context.Context, _ provider.SchemaRequest, resp *provider.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Manage yasp monitors and components as code.",
		Attributes: map[string]schema.Attribute{
			"url": schema.StringAttribute{
				Description: "Base URL of the yasp server, e.g. https://status.example.com. Defaults to $YASP_URL.",
				Optional:    true,
			},
			"token": schema.StringAttribute{
				Description: "An editor or admin API token (Dashboard → API). Defaults to $YASP_TOKEN.",
				Optional:    true,
				Sensitive:   true,
			},
		},
	}
}

func (p *yaspProvider) Configure(ctx context.Context, req provider.ConfigureRequest, resp *provider.ConfigureResponse) {
	var cfg providerModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	url := os.Getenv("YASP_URL")
	if !cfg.URL.IsNull() && !cfg.URL.IsUnknown() {
		url = cfg.URL.ValueString()
	}
	token := os.Getenv("YASP_TOKEN")
	if !cfg.Token.IsNull() && !cfg.Token.IsUnknown() {
		token = cfg.Token.ValueString()
	}
	if url == "" {
		resp.Diagnostics.AddAttributeError(path.Root("url"), "Missing yasp URL", "Set url in the provider block or YASP_URL.")
	}
	if token == "" {
		resp.Diagnostics.AddAttributeError(path.Root("token"), "Missing API token", "Set token in the provider block or YASP_TOKEN. Make one in Dashboard → API.")
	}
	if resp.Diagnostics.HasError() {
		return
	}
	c := newClient(url, token, p.version)
	resp.ResourceData = c
	resp.DataSourceData = c
}

func (p *yaspProvider) Resources(_ context.Context) []func() resource.Resource {
	return []func() resource.Resource{newMonitorResource, newComponentResource}
}

func (p *yaspProvider) DataSources(_ context.Context) []func() datasource.DataSource {
	return nil
}

// clientFrom pulls the configured client out of ProviderData.
func clientFrom(data any) (*Client, bool) {
	if data == nil {
		return nil, true // not configured yet (validation runs)
	}
	c, ok := data.(*Client)
	return c, ok
}
